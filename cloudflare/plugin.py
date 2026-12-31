"""Cloudflare implementation of exposure.controller@1. Only the SDK adapter is bundled."""

import copy
import fnmatch
import hashlib
import json
import re
import secrets
import time
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

API = "https://api.cloudflare.com/client/v4"
ID = re.compile(
    r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})"
)
PORTAL_ORIGIN = "gateway.agents.cloudflare.com"
TEAM = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com")


class Stop(Exception):
    def __init__(self, status, message, *, http_status=None):
        self.http_status = http_status
        self.status = status
        self.message = message


def check(condition, message):
    if not condition:
        raise Stop("blocked", message)


def checked_id(value):
    check(
        isinstance(value, str) and ID.fullmatch(value),
        "A resource ID is missing or invalid.",
    )
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Cloudflare:
    def __init__(self, token):
        check(token, "Connect a Cloudflare account with OAuth or enter a scoped API token first.")
        if ":" in token:
            email, key = token.split(":", 1)
            check(re.fullmatch(r"[^@:\s]+@[^@:\s]+", email) and re.fullmatch(r"[A-Za-z0-9]+", key),
                  "Enter a scoped API token or the account email and Global API key as email:key.")
            self.headers = {"X-Auth-Email": email, "X-Auth-Key": key}
        else:
            self.headers = {"Authorization": "Bearer " + token}
        self.transport = build_opener(NoRedirect())

    def page(self, method, path, body=None, timeout=8):
        request = Request(
            API + path,
            method=method,
            headers={
                **self.headers,
                "Content-Type": "application/json",
            },
            data=None if body is None else json.dumps(body).encode(),
        )
        try:
            with self.transport.open(request, timeout=timeout) as response:
                # Portal inventories embed every synced tool definition.
                raw = response.read(16_777_217)
                check(
                    len(raw) <= 16_777_216,
                    "Cloudflare response exceeds the supported limit.",
                )
                envelope = json.loads(raw)
        except HTTPError as exc:
            status = (
                "retry" if exc.code in {408, 409, 429} or exc.code >= 500 else "blocked"
            )
            raise Stop(
                status,
                f"Cloudflare returned HTTP {exc.code} for {method}. Check permissions and resource configuration.",
                http_status=exc.code,
            ) from None
        except (URLError, OSError, ValueError):
            raise Stop(
                "retry",
                "Cloudflare could not be reached or returned an unreadable response.",
            ) from None
        check(envelope.get("success") is True, "Cloudflare declined the request.")
        return envelope

    def call(self, method, path, body=None, timeout=8):
        return self.page(method, path, body, timeout)["result"]

    def listing(self, path, **params):
        rows = []
        for page in range(1, 101):
            query = urlencode({**params, "page": page, "per_page": 50})
            result = self.page("GET", path + "?" + query)
            batch = result["result"]
            check(isinstance(batch, list), "Unexpected Cloudflare inventory.")
            rows.extend(batch)
            info = result.get("result_info") or {}
            if page >= info.get("total_pages", 101) or len(batch) < 50:
                return rows
        raise Stop("blocked", "Inventory exceeds the supported pagination limit.")


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def lines(value):
    return sorted({line.strip() for line in value.splitlines() if line.strip()})


def recipe(url, headers=None):
    server = {"url": url}
    if headers:
        server["headers"] = headers
    return {"mcpServers": {"remote": server}}


def addresses(app):
    dests = app.get("destinations") or []
    if dests:
        return [
            d.get("uri", "") if d.get("type") == "public"
            else "mcp-server:" + d["mcp_server_id"] if d.get("type") == "via_mcp_server_portal"
            else "<private>"
            for d in dests
        ]
    return app.get("self_hosted_domains") or [app.get("domain") or ""]


def overlaps(pattern, url):
    domain, _, path = pattern.partition("/")
    hostname, _, target = url.partition("/")
    return fnmatch.fnmatchcase(hostname, domain) and (
        not path
        or fnmatch.fnmatchcase(target, path)
        or target.startswith(path.rstrip("/") + "/")
    )


def extra_app_settings(app):
    controlled = {
        "id",
        "aud",
        "created_at",
        "updated_at",
        "domain",
        "destinations",
        "self_hosted_domains",
        "policies",
        "oauth_configuration",
        "read_service_tokens_from_header",
    }
    return digest({k: v for k, v in app.items() if k not in controlled})


def references(app):
    return [p if isinstance(p, str) else p["id"] for p in app.get("policies", [])]


def managed_oauth(redirects, prior=None):
    prior = prior or {}
    return {
        **prior,
        "enabled": True,
        "dynamic_client_registration": {
            **(prior.get("dynamic_client_registration") or {}),
            "enabled": True,
            "allowed_uris": redirects,
            "allow_any_on_loopback": False,
            "allow_any_on_localhost": False,
        },
    }


def portal_server_id(path):
    """The ID prefixes every tool name in the portal, so keep it close to the slug."""
    _, kind, slug, _ = path.split("/")
    name = re.sub(r"[^a-z0-9]+", "-", slug.lower()).strip("-")
    check(name, "An endpoint slug needs a letter or digit to be used in an MCP portal.")
    return (("group-" if kind == "g" else "") + name)[:32].strip("-")


def portal_mapping(entry):
    """Rewrite a portal's server entry from the response shape to the request shape."""
    row = {k: entry[k] for k in ("server_id", "on_behalf", "default_disabled") if entry.get(k) is not None}
    for field in ("updated_tools", "updated_prompts"):
        items = []
        for item in entry.get(field) or []:
            kept = {k: item["portal_" + k] for k in ("enabled", "alias", "description")
                    if item.get("portal_" + k) is not None}
            if kept:
                items.append({"name": item["name"], **kept})
        if items:
            row[field] = items
    return row


def portal_settings(portal):
    """Everything a portal update must send back, because omitted fields can reset."""
    keep = ("name", "hostname", "description", "code_mode", "secure_web_gateway")
    return {
        **{k: portal[k] for k in keep if portal.get(k) is not None},
        "servers": [portal_mapping(s) for s in portal.get("servers") or []],
    }


class Manager:
    """Each invocation checkpoints at most one external mutation, then reads back next pass."""

    def __init__(
        self, api, action, hostname, config, targets, registry, state, approval, continuation,
        portal_token="",
    ):
        self.api, self.action, self.host, self.config = api, action, hostname, config
        self.targets, self.registry = targets, registry
        self.state = copy.deepcopy(state)
        self.ownership = self.state.setdefault("resources", {})
        self.approval = approval
        self.continuation = continuation
        self.portal_token = portal_token
        self.creates = self.state.setdefault("pendingCreates", {})
        self.account = None
        self.choices = {}
        self.changes = []

    def result(self, status, message, **fields):
        return dict(
            status=status,
            message=message,
            state=self.state,
            choices=self.choices,
            **fields,
        )

    def field_change(self, resource, field, before, after, *, redacted=False):
        if before == after:
            return
        if isinstance(before, list) and isinstance(after, list):
            old = {digest(item) for item in before}
            new = {digest(item) for item in after}
            summary = f"{len(old - new)} removed, {len(new - old)} added"
            if old == new:
                summary = "order changed"
        elif redacted:
            if before and after:
                summary = "replace configured value (redacted)"
            else:
                summary = "configured → unset" if before else "unset → configured"
        elif isinstance(after, bool):
            summary = ("on" if before else "off") + " → " + ("on" if after else "off")
        else:
            summary = f"{before} → {after}"
        line = f"{resource} · {field}: {summary}"
        self.changes.append(line if len(line) <= 600 else f"{resource} · {field}: value changed")

    def review(self, key, description, snapshot):
        fingerprint = digest([self.account, self.host, key, description, snapshot])
        if self.action not in ("sync", "teardown") or self.approval != fingerprint:
            return self.result("review", description, review=fingerprint)
        return None

    def prepare_create(self, key, path, body, description, *, manual=False):
        intent = digest([self.account, self.host, key, path, body])
        previous = self.creates.get(key)
        if previous and previous["intent"] == intent and self.continuation == previous["continuation"]:
            return None
        if previous:
            message = "Check Cloudflare for the previous create before approving another attempt. " + description
            review = self.review(key, message, [previous, intent])
            if review:
                return review
        elif manual:
            review = self.review(key, description, intent)
            if review:
                return review
        if self.action != "sync":
            return self.result("progress", description)
        continuation = secrets.token_hex(32)
        self.creates[key] = {"intent": intent, "continuation": continuation}
        return self.result("progress", "Prepared: " + description, continuation=continuation)

    def change(
        self, key, method, path, body, description, *, existing=None, manual=False
    ):
        saved = self.ownership.get(key, {})
        current_id = existing.get("id") if existing else None
        if existing and saved.get("id") != current_id:
            manual = True
        if manual:
            pending = self.review(key, description, [existing, body])
            if pending:
                return pending
        if self.action != "sync":
            return self.result("progress", description)
        if method == "POST":
            prepared = self.prepare_create(key, path, body, description)
            if prepared:
                return prepared
        response = self.api.call(method, path, body)
        identity = checked_id((response or {}).get("id") or current_id)
        self.creates.pop(key, None)
        self.ownership[key] = {
            **saved,
            "id": identity,
            "created": not existing or saved.get("created", False),
        }
        if key.startswith("app:") and method == "POST":
            self.ownership[key].update(createdId=identity, url=body["domain"], links=body["policies"])
        return self.result("progress", description)

    def tunnels(self):
        tunnels = self.api.listing(self.account + "/cfd_tunnel", is_deleted="false")
        return {t["id"]: t["name"] for t in tunnels
                if t.get("remote_config") or t.get("config_src") == "cloudflare"}

    def discover(self):
        missing = []
        def options(key, label, fetch):
            self.choices[key] = {}
            try:
                self.choices[key] = fetch()
            except Stop as exc:
                if exc.http_status != 403:
                    raise
                missing.append(label)

        try:
            options("account", "accounts", lambda: {
                a["id"]: a["name"] for a in self.api.listing("/accounts")})
        except Stop as exc:
            if exc.http_status in (400, 401):
                raise Stop("blocked", "Cloudflare didn't accept this credential. Paste an API token, "
                           "or email:GlobalAPIKey for a legacy key.", http_status=exc.http_status) from None
            raise
        account = self.config.get("account")
        if account and "accounts" not in missing and account not in self.choices["account"]:
            return self.result("discovered", "Choose an account accessible to this credential.")
        if account:
            self.account = "/accounts/" + checked_id(account)
            options("zone", "DNS zones", lambda: {
                z["id"]: z["name"] for z in self.api.listing("/zones", **{"account.id": account})
                if (z.get("account") or {}).get("id") == account})
            zone = self.config.get("zone")
            if zone and zone in self.choices["zone"]:
                domain = self.choices["zone"][zone].lower()
                def hostnames():
                    records = self.api.listing("/zones/" + checked_id(zone) + "/dns_records")
                    return {r["name"]: r["name"] for r in records
                            if r.get("type") in {"A", "AAAA", "CNAME"} and isinstance(r.get("name"), str)
                            and (r["name"] == domain or r["name"].endswith("." + domain))
                            and re.fullmatch(r"[a-z0-9.-]+", r["name"]) and len(r["name"]) <= 240}
                options("publicHostname", "DNS hostnames", hostnames)
            options("tunnel", "tunnels", self.tunnels)
            tunnel = self.config.get("tunnel")
            if tunnel and tunnel in self.choices["tunnel"]:
                def origins():
                    path = f"{self.account}/cfd_tunnel/{checked_id(tunnel)}/configurations"
                    rules = ((self.api.call("GET", path) or {}).get("config") or {}).get("ingress") or []
                    found = {}
                    for rule in rules:
                        url = urlsplit(rule.get("service") or "")
                        if url.scheme in ("http", "https") and url.hostname and not url.username:
                            found.setdefault(f"{url.scheme}://{url.netloc}", f"{url.scheme}://{url.netloc}")
                    return found
                options("origin", "tunnel routes", origins)
            def team():
                org = self.api.call("GET", self.account + "/access/organizations")
                domain = (org or {}).get("auth_domain", "")
                return {domain: domain} if isinstance(domain, str) and TEAM.fullmatch(domain) else {}
            try:
                options("team", "Access team domain", team)
            except Stop as exc:
                if exc.http_status != 404:
                    raise
            options("serviceToken", "service tokens", lambda: {
                t["id"]: t["name"] for t in self.api.listing(self.account + "/access/service_tokens")})
            if self.state.get("binding", {}).get("account") == self.account:
                issued = {v["id"] for k, v in self.ownership.items() if k.startswith("token:") and v.get("created")}
                self.choices["revokeToken"] = {k: v for k, v in self.choices["serviceToken"].items() if k in issued}
        message = ("Choose resources for the selected account." if account else
                   "Choose an account to load its resources." if self.choices["account"] else
                   "No accounts listed. Check credential access or enter an account ID.")
        if missing:
            message += " Missing read permission for " + ", ".join(missing) + ". Manual entry is available."
        return self.result("discovered", message)

    def token(self):
        config = self.config
        ident, name = config.get("serviceToken", ""), config.get("newToken", "").strip()
        check(
            not (ident and name), "Choose one existing service token or one new name."
        )
        if not (ident or name):
            return None, None
        path = self.account + "/access/service_tokens"
        tokens = self.api.listing(path)
        if ident:
            matches = [t for t in tokens if t["id"] == checked_id(ident)]
        else:
            check(
                re.fullmatch(r"[A-Za-z0-9 ._-]{1,60}", name),
                "Invalid service-token name.",
            )
            name = "mcpe-" + digest(self.host)[:10] + "-" + name
            matches = [t for t in tokens if t["name"] == name]
        check(len(matches) <= 1, "Service-token name is ambiguous.")
        key = "token:" + (ident or name)
        if matches:
            token = matches[0]
            check(
                token.get("enabled", True) and token.get("client_id"),
                "Service token is disabled or lacks a client ID.",
            )
            if expires := token.get("expires_at"):
                check(
                    datetime.fromisoformat(expires)
                    > datetime.now(UTC),
                    "Service token expired. Choose a replacement token or issue a new name.",
                )
            if self.ownership.get(key, {}).get("id") != token["id"]:
                message = f"Authorize existing service token {token['id']} for selected OAuth endpoints."
                if key in self.creates:
                    message += " Its one-time secret cannot be recovered. Choose a new name if you need a replacement."
                review = self.review(
                    key,
                    message,
                    [token["id"], token["name"], token["client_id"], token.get("expires_at")],
                )
                if review:
                    return None, review
                self.ownership[key] = {"id": token["id"], "created": False}
                self.creates.pop(key, None)
                return None, self.result("progress", "Service token adopted.")
            return token, None
        check(not ident, "Selected service token is unavailable.")
        body = {"name": name, "duration": "720h"}
        prepared = self.prepare_create(
            key, path, body, f"Issue one new service token named {name} for 720 hours.", manual=True
        )
        if prepared:
            return None, prepared
        token = self.api.call("POST", path, body)
        self.creates.pop(key, None)
        self.ownership[key] = {"id": checked_id(token["id"]), "created": True}
        credentials = {k: token[k] for k in ("client_id", "client_secret")}
        return None, self.result(
            "progress",
            "Service token issued. Retrieve the one-time credential.",
            outputs={"token_" + token["id"].replace("-", ""): json.dumps(credentials)},
        )

    def policy(self, key, decision, include, *, strict=False):
        api = self.account + "/access/policies"
        name = "mcpe-" + digest([self.host, key])[:18]
        wanted = {
            "name": name,
            "decision": decision,
            "include": include,
            "require": [],
            "exclude": [],
        }
        own = self.ownership.get(key, {})
        matches = [
            p for p in self.policies if p["id"] == own.get("id") or p["name"] == name
        ]
        check(len(matches) <= 1, "Policy ownership conflicts with another resource.")
        if not matches:
            return None, self.change(
                key, "POST", api, wanted, f"Create {decision} policy {name}."
            )
        policy = matches[0]
        ident = checked_id(policy["id"])
        current = self.api.call("GET", api + "/" + ident)
        resource = "Policy " + ident
        self.field_change(resource, "Name", current.get("name"), name, redacted=True)
        before = current.get("decision")
        if before not in ("allow", "deny", "bypass", "non_identity"):
            before = "other"
        self.field_change(resource, "Decision", before, decision)
        self.field_change(resource, "Include selectors", current.get("include") or [], include)
        if own.get("id") != ident:
            review = self.review(
                key,
                f"Adopt policy {ident} to manage {decision} selectors. Check all its application references.",
                [current, wanted],
            )
            if review:
                return None, review
            self.ownership[key] = {"id": ident, "created": False}
            self.creates.pop(key, None)
            return None, self.result("progress", "Policy adopted.")
        if strict:
            # An added require or exclude rule would quietly stop exempting some clients.
            check(
                not current.get("require") and not current.get("exclude"),
                f"Bypass policy {ident} has require or exclude rules added outside the plugin. "
                "Remove them in Cloudflare so every bearer client is exempt.",
            )
        for field in ("require", "exclude"):
            wanted[field] = current.get(field, [])
        if any(
            current.get(k, [] if k in ("include", "require", "exclude") else None) != v
            for k, v in wanted.items()
        ):
            # A reusable policy attached to another application must not be edited.
            check(
                not any(
                    ident in references(a) and a["id"] not in self.app_ids
                    for a in self.apps
                ),
                "Policy is in use by an unmanaged application. Resolve sharing before synchronizing.",
            )
            return None, self.change(
                key,
                "PUT",
                api + "/" + ident,
                {**current, **wanted},
                f"Update selectors on policy {ident}.",
                existing=current,
            )
        return ident, None

    def tunnel(self):
        tunnel = checked_id(self.config.get("tunnel"))
        check(
            tunnel in self.choices["tunnel"],
            "Select a remotely managed tunnel in this account.",
        )
        path = f"{self.account}/cfd_tunnel/{tunnel}/configurations"
        observed = self.api.call("GET", path)
        config = observed.get("config") or {}
        rules = copy.deepcopy(config.get("ingress") or [{"service": "http_status:404"}])
        check(
            not rules[-1].get("hostname") and not rules[-1].get("path"),
            "Tunnel has no final catch-all rule.",
        )
        matches = [i for i, r in enumerate(rules) if r.get("hostname") == self.host]
        check(
            len(matches) <= 1 and not any(rules[i].get("path") for i in matches),
            "Several or path-specific tunnel rules use this hostname. Resolve the overlap first.",
        )
        at = matches[0] if matches else len(rules) - 1
        check(
            not any(
                fnmatch.fnmatchcase(self.host, r.get("hostname") or "*")
                for r in rules[:at]
            ),
            "An earlier tunnel ingress rule overlaps this hostname.",
        )
        origin = self.config.get("origin", "")
        parsed = urlsplit(origin)
        check(
            parsed.scheme in ("http", "https")
            and parsed.hostname
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and not parsed.fragment
            and parsed.path in ("", "/"),
            "Enter an HTTP(S) origin without credentials or path.",
        )
        before = rules[at] if matches else {}
        tunnel_origin = {
            **config.get("originRequest", {}),
            **before.get("originRequest", {}),
        }
        check(
            not tunnel_origin.get("access", {}).get("required"),
            "Connector-level Access validation overrides per-path routing. Select a compatible tunnel or change it in Cloudflare.",
        )
        desired = {
            **before,
            "hostname": self.host,
            "service": origin.rstrip("/"),
            "originRequest": {
                **before.get("originRequest", {}),
                "httpHostHeader": self.host,
            },
        }
        resource = "Tunnel " + tunnel
        self.field_change(resource, "Hostname", before.get("hostname", "unset"), self.host)
        self.field_change(resource, "Origin service", before.get("service"), desired["service"], redacted=True)
        self.field_change(resource, "Origin Host header", before.get("originRequest", {}).get("httpHostHeader"),
                          self.host, redacted=True)
        binding = {
            "account": self.account,
            "tunnel": tunnel,
            "zone": checked_id(self.config.get("zone")),
        }
        check(
            self.state.get("binding", binding) == binding,
            "The approved account, zone and tunnel are fixed for this installation.",
        )
        key = "tunnel:" + tunnel
        if key not in self.ownership:
            review = self.review(
                key,
                f"Adopt tunnel {tunnel}. Route only {self.host} to {origin} with the public Host header.",
                [observed, desired],
            )
            if review:
                return review
            self.state["binding"] = binding
            self.ownership[key] = {"id": tunnel, "created": False}
            return self.result("progress", "Tunnel binding approved.")
        if before != desired:
            if self.action != "sync":
                return self.result(
                    "progress", f"Update ingress for {self.host} on {tunnel}."
                )
            rules[at : at + bool(matches)] = [desired]
            current = self.api.call("GET", path)
            check(
                current == observed,
                "Tunnel changed during review. Retry with current configuration.",
            )
            self.api.call("PUT", path, {"config": {**config, "ingress": rules}})
            return self.result(
                "progress", "Updated hostname ingress. Waiting for readback."
            )
        return self.cname(
            "dns:" + checked_id(self.config.get("zone")),
            self.host,
            tunnel + ".cfargotunnel.com",
            "DNS conflicts with this tunnel. Existing records are preserved.",
            f"Create proxied CNAME for {self.host} to the selected tunnel.",
        )

    def cname(self, key, host, target, conflict, description):
        dns = f"/zones/{checked_id(self.config.get('zone'))}/dns_records"
        records = self.api.listing(dns, name=host)
        if not records:
            return self.change(
                key,
                "POST",
                dns,
                {
                    "type": "CNAME",
                    "name": host,
                    "content": target,
                    "proxied": True,
                    "ttl": 1,
                },
                description,
            )
        record = records[0]
        if (
            len(records) == 1
            and record["type"] == "CNAME"
            and record["content"].rstrip(".") == target
            and record.get("proxied")
        ):
            self.creates.pop(key, None)
            return None
        check(
            len(records) == 1
            and record["id"] == self.ownership.get(key, {}).get("id")
            and record["type"] == "CNAME",
            conflict,
        )
        resource = "DNS record " + checked_id(record["id"])
        self.field_change(resource, "CNAME target", record["content"].rstrip("."), target, redacted=True)
        self.field_change(resource, "Proxied", record.get("proxied", False), True)
        return self.change(
            key,
            "PATCH",
            dns + "/" + checked_id(record["id"]),
            {"proxied": True, "content": target},
            f"Repair owned DNS record {record['id']}.",
            existing=record,
        )

    def application(self, target, url, policy_ids, redirects, header):
        path = self.account + "/access/apps"
        key = "app:" + target
        saved = self.ownership.get(key, {})
        matches = [
            a for a in self.apps if a["id"] == saved.get("id") or url in addresses(a)
        ]
        check(len(matches) <= 1, "Multiple Access applications claim this path.")
        if not matches:
            body = {
                "name": "MCP " + url,
                "type": "self_hosted",
                "domain": url,
                "policies": policy_ids,
                "destinations": [{"type": "public", "uri": url}],
                "oauth_configuration": managed_oauth(redirects),
            }
            if header:
                body["read_service_tokens_from_header"] = header
            return None, self.change(
                key, "POST", path, body, f"Create Managed OAuth application for {url}."
            )
        ident = checked_id(matches[0]["id"])
        current = self.api.call("GET", path + "/" + ident)
        check(
            current["type"] == "self_hosted" and len(addresses(current)) == 1,
            "Only a dedicated, single-destination self-hosted application may be adopted.",
        )
        domain = addresses(current)[0]
        check(
            domain == url or (saved.get("id") == ident and domain == saved.get("url")),
            "Application destination was reassigned. Restore it or review ownership.",
        )
        prior = current.get("oauth_configuration") or {}
        desired_oauth = managed_oauth(redirects, prior)
        existing_policy_ids = references(current)
        body = {
            **current,
            "domain": url,
            "destinations": [{"type": "public", "uri": url}],
            "oauth_configuration": desired_oauth,
            "policies": policy_ids,
        }
        if "self_hosted_domains" in body:
            body["self_hosted_domains"] = [url]
        if header or current.get("read_service_tokens_from_header"):
            body["read_service_tokens_from_header"] = header or ""
        changed = (
            url != domain
            or prior != desired_oauth
            or existing_policy_ids != policy_ids
            or (current.get("read_service_tokens_from_header") or "") != header
        )
        resource = "Access application " + ident
        self.field_change(resource, "Destination", domain, url)
        self.field_change(resource, "Managed OAuth enabled", prior.get("enabled", False), True)
        dcr = prior.get("dynamic_client_registration") or {}
        self.field_change(resource, "Dynamic client registration", dcr.get("enabled", False), True)
        self.field_change(resource, "Allowed redirect URIs", dcr.get("allowed_uris") or [], redirects)
        self.field_change(resource, "Allow any loopback redirect", dcr.get("allow_any_on_loopback", False), False)
        self.field_change(resource, "Allow any localhost redirect", dcr.get("allow_any_on_localhost", False), False)
        self.field_change(resource, "Service credential header", current.get("read_service_tokens_from_header") or "",
                          header, redacted=True)
        self.field_change(resource, "Policy links", existing_policy_ids, policy_ids)
        # Removing an administrator-added policy link requires another explicit review.
        unknown = (
            set(existing_policy_ids) - set(saved.get("links", [])) - set(policy_ids)
        )
        if saved.get("id") != ident or unknown:
            detail = (
                f"Adopt application {ident} at {domain}. Manage destination, OAuth redirects, service header "
                f"and policy links. Current links {existing_policy_ids}; selected links {policy_ids}."
            )
            review = self.review(
                key, detail, [current, url, policy_ids, redirects, header]
            )
            if review:
                return None, review
            if saved.get("id") != ident:
                saved = {"created": False}
            saved.update(id=ident, links=existing_policy_ids, url=domain)
            self.ownership[key] = saved
            self.creates.pop(key, None)
            return None, self.result("progress", "Application management approved.")
        if changed:
            if self.action != "sync":
                return None, self.result(
                    "progress",
                    f"Update OAuth configuration and policy links on {ident} for {url}.",
                )
            check(
                self.api.call("GET", path + "/" + ident) == current,
                "Application changed during reconciliation. Retry.",
            )
            self.api.call("PUT", path + "/" + ident, body)
            saved.update(links=policy_ids, url=url)
            return None, self.result(
                "progress", "Updated application. Waiting for readback."
            )
        saved.update(links=policy_ids, url=url)
        saved.setdefault("initialSettings", extra_app_settings(current))
        check(
            current.get("aud"), "Cloudflare has not returned an application audience."
        )
        return current["aud"], None

    def revoke_token(self):
        ident = self.config.get("revokeToken", "").strip()
        if not ident:
            return
        checked_id(ident)
        owned = next(
            (
                v
                for k, v in self.ownership.items()
                if k.startswith("token:") and v["id"] == ident and v.get("created")
            ),
            None,
        )
        check(owned, "Only a service token issued by this installation can be revoked.")
        path = self.account + "/access/service_tokens"
        existing = next((t for t in self.api.listing(path) if t["id"] == ident), None)
        if not existing:
            return
        check(
            ident != self.config.get("serviceToken")
            and existing["name"]
            != "mcpe-" + digest(self.host)[:10] + "-" + self.config.get("newToken", ""),
            "Deselect this token and complete synchronization before revoking it.",
        )
        # Refuse if the token is explicitly linked by an administrator policy.
        policies = self.api.listing(self.account + "/access/policies")
        for policy in policies:
            detail = self.api.call(
                "GET", self.account + "/access/policies/" + checked_id(policy["id"])
            )
            if ident in json.dumps(detail):
                check(
                    policy["id"] == self.ownership.get("machine", {}).get("id")
                    and not any(policy["id"] in references(a) for a in self.apps),
                    "This service token still has a policy in use. Complete the policy change first.",
                )
        review = self.review(
            "revoke",
            f"Permanently revoke plugin-issued service token {ident}.",
            [ident, existing["name"], existing.get("client_id"), existing.get("expires_at")],
        )
        if review:
            return review
        self.api.call("DELETE", path + "/" + ident)
        return self.result("progress", "Service token revoked.")

    def retire(self, key):
        saved = self.ownership[key]
        match = next((a for a in self.apps if a["id"] == saved["id"]), None)
        if not match or not saved.get("created"):
            return None
        if saved.get("createdId") != match["id"]:
            # Older checkpoints could transfer their created flag across adoption.
            saved["created"] = False
            return self.result("progress", f"Retained Access application {match['id']}. "
                               "Its legacy checkpoint lacks ID-bound creation evidence.")
        path = self.account + "/access/apps/" + checked_id(match["id"])
        current = self.api.call("GET", path)
        check(
            addresses(current) == [saved.get("url")]
            and set(references(current)) == set(saved.get("links", [])),
            "Retired application has externally changed destinations or policies. Review it in Cloudflare.",
        )
        message = f"Delete plugin-created Access application {match['id']} at {saved['url']}."
        if key.startswith("bypass:"):
            message += " Cloudflare Access sign-in applies to this path again."
        if saved.get("initialSettings") != extra_app_settings(current):
            message += " Its administrator-maintained settings have changed."
        review = self.review(key, message, current)
        if review:
            return review
        self.api.call("DELETE", path)
        del self.ownership[key]
        return self.result("progress", "Retired the plugin-created Access application.")

    def bypass(self, target, url, covering):
        """Exempt one native bearer path from broader Access apps, after a review."""
        key = "bypass:" + target
        path = self.account + "/access/apps"
        saved = self.ownership.get(key, {})
        owned = any(a["id"] == saved.get("id") for a in self.apps)
        exact = [a for a in self.apps if url in addresses(a) and a["id"] != saved.get("id")]
        pending = key in self.creates
        check(
            not exact or (pending and not owned and len(exact) == 1),
            "An Access application already targets this exact native path. Remove it or choose Native bearer.",
        )
        if not owned and not exact and not covering:
            return None
        policy, step = self.policy("bypass", "bypass", [{"everyone": {}}], strict=True)
        if step:
            return step
        exposure = [self.registry[target]["path"]]
        if exact:
            # A create whose response was lost: adopt it only if it is exactly what was sent.
            ident = checked_id(exact[0]["id"])
            current = self.api.call("GET", path + "/" + ident)
            check(
                current.get("type") == "self_hosted"
                and current.get("name") == "MCP bypass " + url
                and addresses(current) == [url]
                and references(current) == [policy],
                "An Access application already targets this exact native path. Remove it or choose Native bearer.",
            )
            review = self.review(
                key,
                f"Adopt Access bypass application {ident} at https://{url}. It matches the interrupted create. "
                "Cloudflare doesn't ask for sign-in on this path, so mcpelevator's scoped bearer token is its only check.",
                current,
            )
            if review:
                review["exposure"] = exposure
                return review
            self.creates.pop(key, None)
            self.ownership[key] = {"id": ident, "created": True, "createdId": ident, "url": url, "links": [policy]}
            return self.result("progress", "Adopted the Access bypass application.")
        if owned:
            ident = checked_id(saved["id"])
            current = self.api.call("GET", path + "/" + ident)
            check(
                current.get("type") == "self_hosted"
                and addresses(current) in ([url], [saved.get("url")])
                and references(current) == [policy],
                f"Access bypass application {ident} changed outside the plugin. Review it in Cloudflare.",
            )
            if addresses(current) == [url]:
                # Readback confirms the path, including after a move whose response was lost.
                saved["url"] = url
                return None
            # The endpoint was renamed: move the exemption to its new path after a review.
            body = {**current, "name": "MCP bypass " + url, "domain": url,
                    "destinations": [{"type": "public", "uri": url}]}
            if "self_hosted_domains" in body:
                body["self_hosted_domains"] = [url]
            review = self.review(
                key,
                f"Move Access bypass application {ident} from https://{saved['url']} to https://{url}. "
                "Sign-in applies to the old path again and stops on the new one.",
                [current, url],
            )
            if review:
                review["exposure"] = exposure
                return review
            self.api.call("PUT", path + "/" + ident, body)
            saved["url"] = url
            return self.result("progress", "Moved the Access bypass application. Waiting for readback.")
        body = {
            "name": "MCP bypass " + url,
            "type": "self_hosted",
            "domain": url,
            "destinations": [{"type": "public", "uri": url}],
            "policies": [policy],
        }
        apps = "; ".join(f"{a['id']} ({', '.join(addresses(a))})" for a in covering)
        prepared = self.prepare_create(
            key,
            path,
            body,
            f"Exempt https://{url} from Cloudflare Access application {apps}. Cloudflare will stop "
            "asking for sign-in on this path. mcpelevator's scoped bearer token becomes its only check.",
            manual=True,
        )
        if prepared:
            if prepared["status"] == "review":
                prepared["exposure"] = exposure
            return prepared
        ident = checked_id(self.api.call("POST", path, body)["id"])
        self.creates.pop(key, None)
        self.ownership[key] = {"id": ident, "created": True, "createdId": ident, "url": url, "links": [policy]}
        return self.result("progress", "Created the Access bypass application. Waiting for readback.")

    def portal_targets(self, served):
        """Map each portal target to its MCP server ID, after checking the portal fields."""
        if not served:
            return {}
        host = self.config.get("portalHost", "").strip().lower()
        check(
            re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}", host),
            "Enter a portal hostname, for example portal.example.com.",
        )
        check(host != self.host, "The portal needs its own hostname, separate from the public MCP hostname.")
        check(
            re.fullmatch(r"mcpe_[A-Za-z0-9_-]{20,200}", self.portal_token or ""),
            "Paste a mcpelevator access token for the portal. It starts with mcpe_.",
        )
        check(
            self.ownership.get("portal", {}).get("url", host) == host,
            "The hostname of a published portal is fixed. Take every endpoint out of portal mode, "
            "synchronize, then enter the new hostname.",
        )
        if "portal" not in self.ownership:
            zone = self.api.call("GET", "/zones/" + checked_id(self.config.get("zone")))["name"]
            check(host.endswith("." + zone.lower()), f"The portal hostname must be a subdomain of {zone}.")
        self.portal_host = host
        wanted = {target: portal_server_id(self.registry[target]["path"]) for target in sorted(served)}
        check(
            len(set(wanted.values())) == len(wanted),
            "Two endpoints share one MCP server ID in the portal. Rename one of their slugs.",
        )
        return wanted

    def update_portal(self, portal, servers, description):
        if self.action not in ("sync", "teardown"):
            return self.result("progress", description)
        path = self.portal_api + "/portals/" + portal["id"]
        settings = portal_settings(portal)
        check(
            portal_settings(self.api.call("GET", path)) == settings,
            "Portal changed during reconciliation. Retry.",
        )
        self.api.call("PUT", path, {**settings, "servers": servers})
        return self.result("progress", description)

    def retire_portal(self, wanted):
        """Withdraw servers that left portal mode or were renamed, then an empty portal."""
        stale = {}
        for key, saved in self.ownership.items():
            kind, _, target = key.partition(":")
            # A renamed slug can keep its server ID, and Cloudflare can't change a server's URL.
            if kind == "mcpserver" and (
                wanted.get(target) != saved["id"]
                or saved["url"] != "https://" + self.host + self.registry[target]["path"]
            ):
                stale[target] = saved
        own = self.ownership.get("portal")
        portal = next((p for p in self.portals if own and p["id"] == own["id"]), None)
        if portal:
            servers = portal_settings(portal)["servers"]
            gone = {saved["id"] for saved in stale.values()}
            keep = [s for s in servers if s["server_id"] not in gone]
            if not wanted and not keep and own.get("created"):
                review = self.review(
                    "portal",
                    f"Delete plugin-created MCP portal {portal['id']} at https://{portal['hostname']}/mcp.",
                    portal_settings(portal),
                )
                if review:
                    return review
                self.api.call("DELETE", self.portal_api + "/portals/" + portal["id"])
                del self.ownership["portal"]
                return self.result("progress", "Deleted the MCP portal.")
            if keep != servers:
                return self.update_portal(portal, keep, f"Detach unpublished servers from MCP portal {portal['id']}.")
        if own and not wanted:
            # Either already deleted, or kept because it serves servers added in Cloudflare.
            del self.ownership["portal"]
        app = self.ownership.get("portalapp")
        if app and not wanted:
            if not any(p["hostname"] == app["url"] for p in self.portals):
                step = self.retire("portalapp")
                if step:
                    return step
            # A kept portal keeps its sign-in, and a new hostname gets an application of its own.
            self.ownership.pop("portalapp", None)
        for target, saved in stale.items():
            ident, app_key = saved["id"], "mcpapp:" + target
            attached = any(s["server_id"] == ident for p in self.portals for s in p.get("servers") or [])
            # The plugin can have created the application of a server it adopted.
            if app_key in self.ownership and not attached:
                step = self.retire(app_key)
                if step:
                    return step
            if saved.get("created") and not attached:
                server = next((s for s in self.mcp_servers if s["id"] == ident), None)
                if server:
                    review = self.review(
                        "mcpserver:" + target,
                        f"Delete plugin-created MCP server {ident} for {server['hostname']} from Cloudflare.",
                        [ident, server["hostname"]],
                    )
                    if review:
                        return review
                    self.api.call("DELETE", self.portal_api + "/servers/" + ident)
                    self.state.get("toolSync", {}).pop(ident, None)
                    self.ownership.pop(app_key, None)
                    del self.ownership["mcpserver:" + target]
                    return self.result("progress", "Deleted the MCP server entry.")
            self.ownership.pop(app_key, None)
            del self.ownership["mcpserver:" + target]
        return None

    def mcp_server(self, target, ident):
        key, path = "mcpserver:" + target, self.portal_api + "/servers"
        url = "https://" + self.host + self.registry[target]["path"]
        saved, proof = self.ownership.get(key, {}), digest(self.portal_token)
        current = next((s for s in self.mcp_servers if s["id"] == ident), None)
        if not current:
            body = {
                "id": ident,
                "name": (self.registry[target].get("name") or ident)[:350],
                "hostname": url,
                "auth_type": "bearer",
                "auth_credentials": self.portal_token,
            }
            prepared = self.prepare_create(key, path, body, f"Register MCP server {ident} for {url}.")
            if prepared:
                return prepared
            self.api.call("POST", path, body)
            self.creates.pop(key, None)
            self.ownership[key] = {"id": ident, "created": True, "url": url, "proof": proof}
            return self.result("progress", f"Registered MCP server {ident}.")
        check(
            current["hostname"].rstrip("/") == url and current["auth_type"] == "bearer",
            f"MCP server ID {ident} is already used in Cloudflare with another URL or sign-in type. "
            "Rename this endpoint's slug or remove that entry.",
        )
        if saved.get("id") != ident:
            review = self.review(
                key,
                f"Adopt MCP server {ident} for {url}. Its stored credential is replaced with the portal's "
                "mcpelevator token.",
                [ident, url, current["name"]],
            )
            if review:
                return review
            self.ownership[key] = {"id": ident, "created": key in self.creates, "url": url}
            self.creates.pop(key, None)
            return self.result("progress", "MCP server adopted.")
        if saved.get("proof") != proof:
            message = f"Update the mcpelevator token stored on MCP server {ident}."
            if self.action == "sync":
                self.api.call("PUT", path + "/" + ident, {"auth_credentials": self.portal_token})
                saved["proof"] = proof
            return self.result("progress", message)
        return None

    def portal_application(self, key, kind, address, policy_ids, redirects=None):
        """The Access application that decides who sees one portal server, or the portal itself."""
        path, saved = self.account + "/access/apps", self.ownership.get(key, {})
        matches = [a for a in self.apps if a["id"] == saved.get("id") or address in addresses(a)]
        check(len(matches) <= 1, f"Multiple Access applications claim {address}.")
        name = "MCP portal " + address
        if not matches:
            if kind == "mcp":
                body = {"destinations": [{"type": "via_mcp_server_portal",
                                          "mcp_server_id": address.partition(":")[2]}]}
            else:
                body = {"domain": address, "destinations": [{"type": "public", "uri": address}],
                        "oauth_configuration": managed_oauth(redirects)}
            body.update(name=name, type=kind, policies=policy_ids)
            prepared = self.prepare_create(key, path, body, f"Create Access application for {address}.")
            if prepared:
                return prepared
            ident = checked_id(self.api.call("POST", path, body)["id"])
            self.creates.pop(key, None)
            self.ownership[key] = {"id": ident, "created": True, "createdId": ident, "url": address,
                                   "links": policy_ids}
            return self.result("progress", f"Created Access application for {address}.")
        ident = checked_id(matches[0]["id"])
        current = self.api.call("GET", path + "/" + ident)
        check(
            current.get("type") == kind and addresses(current) == [address],
            f"Access application {ident} for {address} has another type or extra destinations. "
            "Review it in Cloudflare.",
        )
        links, desired = references(current), {**current, "policies": policy_ids}
        resource = "Access application " + ident
        self.field_change(resource, "Policy links", links, policy_ids)
        if redirects is not None:
            prior = current.get("oauth_configuration") or {}
            desired["oauth_configuration"] = managed_oauth(redirects, prior)
            dcr = prior.get("dynamic_client_registration") or {}
            self.field_change(resource, "Managed OAuth enabled", prior.get("enabled", False), True)
            self.field_change(resource, "Allowed redirect URIs", dcr.get("allowed_uris") or [], redirects)
        # Removing an administrator-added policy link requires another explicit review.
        if saved.get("id") != ident or set(links) - set(saved.get("links", [])) - set(policy_ids):
            review = self.review(
                key,
                f"Manage Access application {ident} for {address}. Current policy links {links}; "
                f"selected links {policy_ids}.",
                [current, policy_ids, redirects],
            )
            if review:
                return review
            if saved.get("id") != ident:
                created = key in self.creates and current.get("name") == name
                saved = {"id": ident, "created": created, **({"createdId": ident} if created else {})}
            saved.update(url=address, links=links)
            self.ownership[key] = saved
            self.creates.pop(key, None)
            if links != policy_ids:
                # The approval covers this exact update, so apply it in the same pass.
                self.api.call("PUT", path + "/" + ident, desired)
                saved["links"] = policy_ids
            return self.result("progress", "Application management approved.")
        # Responses expand policy links into objects, so compare their IDs.
        if links != policy_ids or desired.get("oauth_configuration") != current.get("oauth_configuration"):
            if self.action == "sync":
                check(
                    self.api.call("GET", path + "/" + ident) == current,
                    "Application changed during reconciliation. Retry.",
                )
                self.api.call("PUT", path + "/" + ident, desired)
                saved["links"] = policy_ids
            return self.result("progress", f"Update sign-in settings on {ident} for {address}.")
        saved["links"] = policy_ids
        saved.setdefault("initialSettings", extra_app_settings(current))
        return None

    def portal(self, wanted):
        host, path = self.portal_host, self.portal_api + "/portals"
        ident = "mcpe-" + digest([self.host, host])[:16]
        own = self.ownership.get("portal", {})
        managed = {i: {"server_id": i, "on_behalf": False} for i in wanted.values()}
        matches = [p for p in self.portals if p["hostname"] == host or p["id"] in (ident, own.get("id"))]
        check(len(matches) <= 1, "Several MCP portals claim this hostname or ID.")
        if not matches:
            check(len(managed) <= 120, "Cloudflare allows 120 servers in one MCP portal.")
            body = {"id": ident, "name": host, "hostname": host, "servers": list(managed.values())}
            prepared = self.prepare_create("portal", path, body, f"Create MCP portal at https://{host}/mcp.")
            if prepared:
                return prepared
            self.api.call("POST", path, body)
            self.creates.pop("portal", None)
            self.ownership["portal"] = {"id": ident, "created": True, "url": host}
            return self.result("progress", "Created the MCP portal.")
        current = matches[0]
        check(
            current["id"] in (ident, own.get("id")) and current["hostname"] == host,
            "Another MCP portal uses this hostname, or this portal moved. Choose a different portal hostname.",
        )
        if own.get("id") != current["id"]:
            review = self.review(
                "portal", f"Adopt MCP portal {current['id']} at https://{host}/mcp.", portal_settings(current)
            )
            if review:
                return review
            self.ownership["portal"] = {"id": current["id"], "created": "portal" in self.creates, "url": host}
            self.creates.pop("portal", None)
            return self.result("progress", "MCP portal adopted.")
        # Servers an administrator attached in Cloudflare, and every tool override, stay as they are.
        servers = portal_settings(current)["servers"]
        desired = [
            {**s, "on_behalf": False} if managed.pop(s["server_id"], None) and s.get("on_behalf") else s
            for s in servers
        ] + list(managed.values())
        if desired != servers:
            check(len(desired) <= 120, "Cloudflare allows 120 servers in one MCP portal.")
            return self.update_portal(current, desired, f"Update the servers attached to MCP portal {current['id']}.")
        return None

    def unsynced(self, wanted):
        """Portal servers whose tools Cloudflare hasn't loaded, or that changed since."""
        states = {s["id"]: s.get("status") for s in self.mcp_servers}
        due = []
        for target, ident in wanted.items():
            tools = self.registry[target].get("tools", "")
            saved = self.state.get("toolSync", {}).get(ident, {})
            current = states.get(ident) == "ready" and (not tools or saved.get("tools") == tools)
            if ident in states and not current and time.time() >= saved.get("retry", 0):
                due.append((ident, tools))
        return due

    def sync_tools(self):
        """Runs while the routes are open. Failures only delay the next attempt."""
        started = time.monotonic()
        wanted = {t: portal_server_id(self.registry[t]["path"]) for t, mode in self.targets.items() if mode == "portal"}
        servers = f"/accounts/{checked_id(self.config.get('account'))}/access/ai-controls/mcp/servers"
        self.mcp_servers = self.api.listing(servers)
        due = self.unsynced(wanted)
        synced = {k: v for k, v in self.state.get("toolSync", {}).items() if k in wanted.values()}
        self.state["toolSync"] = synced
        for ident, tools in due:
            # The gateway allows 30 seconds. The rest go in the next follow-up.
            if time.monotonic() - started > 8:
                break
            try:
                done = self.api.call("POST", f"{servers}/{ident}/sync", timeout=15).get("status") == "ready"
            except Stop:
                done = False
            if done:
                synced[ident] = {"tools": tools}
            else:
                failures = synced.get(ident, {}).get("failures", 0) + 1
                # Every attempt wakes an idle server, so back off to an hour.
                synced[ident] = {"failures": failures, "retry": time.time() + min(3600, 60 * 2 ** min(failures, 6))}
        return self.result("ready", "Tool sync finished.")

    def publish_portal(self, wanted, policy_ids, redirects):
        for target, ident in wanted.items():
            step = self.mcp_server(target, ident) or self.portal_application(
                "mcpapp:" + target, "mcp", "mcp-server:" + ident, policy_ids
            )
            if step:
                return step
        # DNS comes last, so the hostname never resolves before its sign-in policy exists.
        return (
            self.portal(wanted)
            or self.portal_application("portalapp", "mcp_portal", self.portal_host, policy_ids, redirects)
            or self.cname(
                "dns-portal:" + self.config["zone"],
                self.portal_host,
                PORTAL_ORIGIN,
                "DNS already has a different record for the portal hostname. Existing records are preserved.",
                f"Create proxied CNAME for the MCP portal at {self.portal_host}.",
            )
        )

    def teardown_plan(self):
        """What this installation created and still owns, in deletion order, and what stays."""
        own, plan, kept = self.ownership, [], []
        self.portal_api = self.account + "/access/ai-controls/mcp"
        apps_path, policies_path = self.account + "/access/apps", self.account + "/access/policies"

        def remove(key, line, snapshot, path=None, act=None):
            plan.append((key, line, digest([line, snapshot]), act or (lambda: self.api.call("DELETE", path))))

        for key, saved in own.items():
            if not saved.get("created") and not key.startswith("tunnel:"):
                kept.append(f"{key.partition(':')[0]} {saved['id']}, which existed before")
        kept += [f"anything left by an interrupted create ({key.partition(':')[0]}). Check Cloudflare"
                 for key in self.creates]

        servers, portals = [], []
        if any(key.startswith(("portal", "mcpserver:")) for key in own):
            servers = self.api.listing(self.portal_api + "/servers")
            portals = self.api.listing(self.portal_api + "/portals")
        saved = own.get("portal", {})
        ours = {v["id"] for k, v in own.items() if k.startswith("mcpserver:")}
        portal = next((p for p in portals if p["id"] == saved.get("id")), None)
        attached = portal_settings(portal)["servers"] if portal else []
        outside = [s for s in attached if s["server_id"] not in ours]
        keep_portal = bool(portal and (outside or not saved.get("created")))
        elsewhere = {s["server_id"] for p in portals if p is not portal for s in p.get("servers") or []}

        # The public route closes first, so nothing is reachable while its sign-in goes away.
        for key in [k for k in own if k.startswith("tunnel:")]:
            path = f"{self.account}/cfd_tunnel/{checked_id(own[key]['id'])}/configurations"
            try:
                observed = self.api.call("GET", path)
            except Stop as exc:
                if exc.http_status == 404:
                    continue
                raise
            config = observed.get("config") or {}
            rules = config.get("ingress") or []
            rule = next((r for r in rules if r.get("hostname") == self.host and not r.get("path")), None)
            if rule:
                def withdraw(path=path, observed=observed, config=config, rules=rules, rule=rule):
                    check(self.api.call("GET", path) == observed, "Tunnel changed during removal. Retry.")
                    self.api.call("PUT", path, {"config": {**config, "ingress": [r for r in rules if r is not rule]}})

                remove(key, f"Tunnel route for {self.host}", rule, act=withdraw)

        portal_host = (saved.get("url") or own.get("portalapp", {}).get("url")
                       or self.config.get("portalHost", "").strip().lower())
        for kind, host in (("dns", self.host), ("dns-portal", portal_host)):
            for key in [k for k in own if k.partition(":")[0] == kind and own[k].get("created") and host]:
                path = f"/zones/{checked_id(key.partition(':')[2])}/dns_records"
                record = next((d for d in self.api.listing(path, name=host) if d["id"] == own[key]["id"]), None)
                if record and kind == "dns-portal" and keep_portal:
                    kept.append(f"DNS record for {host}, which the portal still uses")
                elif record:
                    remove(key, f"DNS record for {host}", [record["type"], record["content"]],
                           path + "/" + checked_id(record["id"]))

        if portal and not keep_portal:
            remove("portal", f"MCP portal at https://{portal['hostname']}/mcp", portal_settings(portal),
                   self.portal_api + "/portals/" + portal["id"])
        elif portal:
            kept.append(f"MCP portal {portal['hostname']}, which serves servers added outside the plugin or existed before")
            if len(outside) != len(attached):
                remove("portal", f"This plugin's servers from MCP portal {portal['hostname']}",
                       sorted(s["server_id"] for s in attached if s["server_id"] in ours),
                       act=lambda: self.update_portal(portal, outside, "Detached this plugin's servers."))

        removed = set()
        self.apps = self.api.listing(apps_path)
        for key in [k for k in own if k.startswith(("portalapp", "mcpapp:", "app:", "bypass:")) and own[k].get("created")]:
            app = own[key]
            if not any(a["id"] == app["id"] for a in self.apps):
                continue
            path = apps_path + "/" + checked_id(app["id"])
            current = self.api.call("GET", path)
            server = own.get("mcpserver:" + key.partition(":")[2], {}).get("id") if key.startswith("mcpapp:") else None
            if (app.get("createdId") != app["id"] or addresses(current) != [app.get("url")]
                    or (key == "portalapp" and keep_portal) or server in elsewhere):
                kept.append(f"Access application {app['id']}, which is still in use or changed outside the plugin")
                continue
            removed.add(app["id"])
            remove(key, f"Access application for {app['url']}",
                   [sorted(references(current)), extra_app_settings(current)], path)

        for key in [k for k in own if k.startswith("mcpserver:") and own[k].get("created")]:
            server = next((s for s in servers if s["id"] == own[key]["id"]), None)
            if server and server["id"] in elsewhere:
                kept.append(f"MCP server {server['id']}, which another portal uses")
            elif server:
                remove(key, f"MCP server {server['id']} for {server['hostname']}", server["hostname"],
                       self.portal_api + "/servers/" + server["id"])

        policies = {}
        if any(k in ("human", "machine", "bypass") or k.startswith("token:") for k in own):
            policies = {p["id"]: p for p in self.api.listing(policies_path)}
        for key in ("human", "machine", "bypass"):
            policy = policies.get(own.get(key, {}).get("id")) if own.get(key, {}).get("created") else None
            if not policy:
                continue
            if any(policy["id"] in references(a) and a["id"] not in removed for a in self.apps):
                kept.append(f"Access policy {policy['name']}, which another application uses")
                continue
            del policies[policy["id"]]
            remove(key, f"Access policy {policy['name']}", [policy.get("decision"), policy.get("include")],
                   policies_path + "/" + checked_id(policy["id"]))

        issued = [v["id"] for k, v in own.items() if k.startswith("token:") and v.get("created")]
        if issued:
            path = self.account + "/access/service_tokens"
            live = {t["id"]: t for t in self.api.listing(path)}
            used = json.dumps([self.api.call("GET", policies_path + "/" + checked_id(i)) for i in policies])
            for ident in issued:
                if ident in live and ident in used:
                    kept.append(f"Service token {live[ident]['name']}, which another policy uses")
                elif ident in live:
                    remove("token:" + ident, f"Service token {live[ident]['name']}", ident,
                           path + "/" + checked_id(ident))
        return plan, kept

    def teardown(self):
        """Delete one resource per pass. A single review covers the exact list shown."""
        if not self.ownership and not self.creates:
            return self.result("ready", "Nothing to remove from Cloudflare.")
        self.account = "/accounts/" + checked_id(self.config.get("account"))
        plan, kept = self.teardown_plan()
        marks = {key: mark for key, _, mark, _ in plan}
        approved = self.state.get("teardown", {})
        if any(approved.get(key) != mark for key, mark in marks.items()):
            review = self.review(
                "teardown",
                f"Delete {len(plan)} thing{'s' if len(plan) != 1 else ''} this plugin created in Cloudflare. "
                "The list is under Proposed changes.",
                [marks, kept],
            )
            if review:
                listed = ["Delete · " + line for _, line, _, _ in plan] + ["Keep · " + line for line in kept]
                review["preview"] = [line[:600] for line in listed[:512]]
                return review
            self.state["teardown"] = marks
        if not plan:
            return self.result("ready", "Everything this plugin created in Cloudflare is gone.")
        _, line, _, act = plan[0]
        act()
        return self.result("progress", f"Removed: {line}. {len(plan) - 1} left."[:1024])

    def reconcile(self):
        if self.action == "discover":
            return self.discover()
        self.account = "/accounts/" + checked_id(self.config.get("account"))
        self.choices["tunnel"] = self.tunnels()
        step = self.tunnel()
        if step:
            return step
        config = self.config
        team = config.get("team", "")
        check(
            TEAM.fullmatch(team),
            "Enter the trusted team hostname under cloudflareaccess.com.",
        )
        issuer = "https://" + team
        emails, redirects = (
            lines(config.get("emails", "")),
            lines(config.get("redirects", "")),
        )
        check(
            all(re.fullmatch(r"[^@\s*]+@[^@\s*]+\.[^@\s*]+", e) for e in emails),
            "Use exact identity emails.",
        )
        for uri in redirects:
            parsed = urlsplit(uri)
            check(
                parsed.scheme
                and parsed.scheme not in ("javascript", "file", "data")
                and not parsed.fragment
                and not parsed.username
                and not parsed.password
                and "*" not in uri
                and (
                    parsed.scheme != "http"
                    or parsed.hostname in ("localhost", "127.0.0.1", "::1")
                ),
                "Use exact HTTPS, custom-scheme or loopback callback URIs.",
            )
        header = config.get("singleHeader", "").strip().lower()
        check(
            not header
            or header == "authorization"
            or re.fullmatch(r"x-[a-z0-9-]{1,50}", header),
            "Use a dedicated X- header or Authorization for single-header Service Auth.",
        )
        selected = {k for k, v in self.targets.items() if v in ("oauth", "both")}
        served = {k for k, v in self.targets.items() if v == "portal"}
        check(
            not (selected or served) or (emails and redirects),
            "Managed OAuth and MCP portals require identity emails and allowed redirect URIs.",
        )
        wanted = self.portal_targets(served)
        self.apps = self.api.listing(self.account + "/access/apps")
        self.app_ids = {
            v["id"] for k, v in self.ownership.items() if k.startswith(("app:", "bypass:", "mcpapp:", "portalapp"))
        }
        for key in list(self.ownership):
            kind, _, target = key.partition(":")
            if (kind == "app" and target not in selected) or (
                kind == "bypass" and self.targets.get(target) != "bypass"
            ):
                step = self.retire(key)
                if step:
                    return step
        self.portal_api = self.account + "/access/ai-controls/mcp"
        if wanted or any(k.startswith(("mcpserver:", "portal")) for k in self.ownership):
            self.mcp_servers = self.api.listing(self.portal_api + "/servers")
            self.portals = self.api.listing(self.portal_api + "/portals")
            step = self.retire_portal(wanted)
            if step:
                return step
        token = None
        policy_ids = []
        if selected or wanted or "bypass" in self.targets.values():
            self.policies = self.api.listing(self.account + "/access/policies")
        if selected or wanted:
            token, step = self.token()
            if step:
                return step
            allow, step = self.policy(
                "human", "allow", [{"email": {"email": email}} for email in emails]
            )
            if step:
                return step
            if token:
                service, step = self.policy(
                    "machine",
                    "non_identity",
                    [{"service_token": {"token_id": token["id"]}}],
                )
                if step:
                    return step
                policy_ids.append(service)
            policy_ids.append(allow)
        if wanted:
            step = self.publish_portal(wanted, policy_ids, redirects)
            if step:
                return step

        endpoints, recipes = [], {}
        pair = {
            "CF-Access-Client-Id": "<CF_CLIENT_ID>",
            "CF-Access-Client-Secret": "<CF_CLIENT_SECRET>",
        }
        for target, mode in sorted(self.targets.items()):
            path = self.registry[target]["path"]
            url = "https://" + self.host
            if mode in ("both", "bearer", "bypass", "portal"):
                # Every Access app counts except this endpoint's own exemption.
                own = self.ownership.get("bypass:" + target, {}).get("id")
                covering = [
                    app for app in self.apps
                    if app["id"] != own
                    and any(overlaps(domain, self.host + path) for domain in addresses(app))
                ]
                check(
                    not covering or mode != "portal",
                    "An Access application covers the path the MCP portal connects to. Narrow it.",
                )
                check(
                    not covering or mode == "bypass",
                    "An Access application also covers a native bearer path. Narrow it, or choose "
                    "Native bearer outside Access to exempt the path after review.",
                )
                if mode == "bypass":
                    step = self.bypass(target, self.host + path, covering)
                    if step:
                        return step
                endpoints.append({"path": path, "target": target, "auth": "bearer"})
                if mode != "portal":
                    recipes[path + " bearer"] = recipe(
                        url + path, {"Authorization": "Bearer <MCPE_TOKEN>"}
                    )
            if mode not in ("both", "oauth"):
                continue
            alias = "/access" + path
            audience, step = self.application(
                target,
                self.host + alias,
                policy_ids,
                redirects,
                header if token else "",
            )
            if step:
                return step
            identities = {"email": emails}
            if token:
                identities["common_name"] = [token["client_id"]]
            endpoints.append(
                {
                    "path": alias,
                    "target": target,
                    "auth": "assertion",
                    "assertion": {
                        "header": "cf-access-jwt-assertion",
                        "userClaim": "email",
                        "requiredClaims": {"type": "app"},
                        "audience": audience,
                        "issuer": issuer,
                        "jwks": issuer + "/cdn-cgi/access/certs",
                        "identities": identities,
                    },
                }
            )
            recipes[alias + " OAuth"] = recipe(url + alias)
            if token:
                recipes[alias + " Service Auth"] = recipe(url + alias, pair)
                if header:
                    recipes[alias + " single header"] = recipe(
                        url + alias,
                        {header: json.dumps({k.lower(): v for k, v in pair.items()})},
                    )
        step = self.revoke_token()
        if step:
            return step
        message = f"Verified {len(endpoints)} endpoints on {self.host}."
        follow_up = False
        if wanted:
            portal = f"https://{self.portal_host}/mcp"
            recipes["MCP portal OAuth"] = recipe(portal)
            if token:
                recipes["MCP portal Service Auth"] = recipe(portal, pair)
            # Cloudflare reads tools through the routes this result opens, so ask to be called again.
            follow_up = bool(self.unsynced(wanted))
            states = {s["id"]: s.get("status") for s in self.mcp_servers}
            missing = sorted(ident for ident in wanted.values() if states.get(ident) != "ready")
            if missing:
                message += (
                    " Cloudflare hasn't loaded tools for " + ", ".join(missing[:10])
                    + (f" and {len(missing) - 10} more" if len(missing) > 10 else "")
                    + " yet. The plugin keeps retrying. If this stays, check that the server runs."
                )
        return self.result(
            "ready",
            message,
            endpoints=endpoints,
            recipes=recipes,
            followUp=follow_up,
        )


def reconcile(
    action, hostname, config, targets, registry, state, approval, credentials, continuation=""
):
    if action == "sync":
        # Publishing again ends a removal, so a later one needs its own review.
        state.pop("teardown", None)
    try:
        manager = Manager(
            Cloudflare(credentials.get("apiToken")),
            action,
            hostname,
            config,
            targets,
            registry,
            state,
            approval,
            continuation,
            credentials.get("portalToken", ""),
        )
        if action == "published":
            return manager.sync_tools()
        if action == "teardown":
            return manager.teardown()
        result = manager.reconcile()
        if action == "preview" or result["status"] == "review":
            planned = manager.changes.copy()
            for target, mode in sorted(targets.items()):
                path = registry[target]["path"]
                if mode in ("bearer", "both"):
                    planned.append(f"Native bearer · https://{hostname}{path}")
                if mode == "portal":
                    planned.append(f"MCP portal · https://{config.get('portalHost', '')}/mcp serves {path}")
                if mode == "bypass":
                    planned.append(f"Native bearer outside Access · https://{hostname}{path}")
                if mode in ("oauth", "both"):
                    planned.append(f"Managed OAuth · https://{hostname}/access{path}")
            if len(planned) > 512:
                planned[511:] = [f"{len(planned) - 511} more public endpoints."]
            result["preview"] = planned
        if action in ("preview", "discover"):
            result["state"] = state
        return result
    except Stop as exc:
        return {"status": exc.status, "message": exc.message, "state": state}
