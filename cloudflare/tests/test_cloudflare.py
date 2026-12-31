import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plugin
from fake_cloud import APP, CONFIG, DNS, HOST, POLICY, PORTALS, SERVERS, TOKEN, FakeCloud

PORTAL = "portal.example.test"
PORTAL_TOKEN = "mcpe_" + "fixture-token-" * 3


class Reconciliation(unittest.TestCase):
    def setUp(self):
        self.cloud = FakeCloud()
        self.state = {}
        self.continuation = ""
        self.config = dict(CONFIG)
        self.portal_token = PORTAL_TOKEN
        self.registry = {
            "id1": {"path": "/s/example/mcp"},
            "group:lab:1": {"path": "/g/lab/mcp"},
        }
        self.targets = {"id1": "both", "group:lab:1": "oauth"}

    def step(self, action="sync", approval=""):
        with patch.object(plugin, "Cloudflare", return_value=self.cloud):
            outcome = plugin.reconcile(
                action,
                HOST,
                self.config,
                self.targets,
                self.registry,
                self.state,
                approval,
                {"apiToken": "fixture-api-token", "portalToken": self.portal_token},
                continuation=self.continuation if action == "sync" else "",
            )
        if action == "sync":
            self.continuation = outcome.get("continuation", "")
        self.state = json.loads(json.dumps(outcome["state"]))
        return outcome

    def converge(self):
        approval = ""
        for _ in range(35):
            result = self.step(approval=approval)
            if result["status"] == "ready":
                return result
            self.assertIn(result["status"], ("review", "progress"), result["message"])
            approval = result.get("review", "")
        self.fail("Reconciliation did not converge")

    def test_install_modes_drift_rename_delete(self):
        planned = self.step("preview")
        self.assertEqual(self.state, {})
        self.assertFalse(self.cloud.writes)
        self.assertEqual(self.step(approval="0" * 64)["review"], planned["review"])
        ready = self.converge()
        self.assertEqual(
            {r["path"] for r in ready["endpoints"]},
            {"/s/example/mcp", "/access/s/example/mcp", "/access/g/lab/mcp"},
        )
        writes = len(self.cloud.writes)
        self.assertEqual(self.step()["status"], "ready")
        self.assertEqual(len(self.cloud.writes), writes)
        app = next(
            a
            for a in self.cloud.collections[APP].values()
            if "/s/example" in a["domain"]
        )
        app["app_launcher_visible"] = False
        app["oauth_configuration"]["enabled"] = False
        self.converge()
        self.assertFalse(self.cloud.collections[APP][app["id"]]["app_launcher_visible"])
        self.registry["id1"]["path"] = "/s/new-name/mcp"
        self.targets.pop("group:lab:1")
        ready = self.converge()
        self.assertEqual(
            {r["path"] for r in ready["endpoints"]},
            {"/s/new-name/mcp", "/access/s/new-name/mcp"},
        )
        self.assertEqual(set(self.cloud.collections[APP]), {app["id"]})
        self.assertEqual(
            self.cloud.config["config"]["ingress"][0]["hostname"],
            "unrelated.example.test",
        )
        self.assertEqual(
            self.cloud.config["config"]["originRequest"], {"connectTimeout": 10}
        )
        self.targets = {}
        self.assertEqual(self.converge()["endpoints"], [])

    def test_removing_owned_application_requires_current_delete_approval(self):
        self.targets = {"id1": "oauth"}
        self.converge()
        app, = self.cloud.collections[APP].values()
        self.targets.clear()
        review = self.step()
        self.assertEqual(review["status"], "review")
        self.assertIn(app["id"], review["message"])
        self.assertIn("delete", review["message"].lower())
        self.assertIn(app["id"], self.cloud.collections[APP])
        self.assertFalse(review.get("endpoints"))
        app["session_duration"] = "2h"
        changed = self.step(approval=review["review"])
        self.assertEqual(changed["status"], "review")
        self.assertNotEqual(changed["review"], review["review"])
        self.assertIn(app["id"], self.cloud.collections[APP])
        self.step(approval=changed["review"])
        self.assertNotIn(app["id"], self.cloud.collections[APP])

    def test_legacy_checkpoint_without_id_bound_creation_evidence_retains_the_app(self):
        self.targets = {"id1": "oauth"}
        self.converge()
        app, = self.cloud.collections[APP].values()
        # 0.3.0 kept this flag when a replacement ID was adopted at the same URL.
        self.state["resources"]["app:id1"] = {
            "id": app["id"], "created": True, "url": app["domain"], "links": app["policies"],
        }
        self.targets.clear()
        self.converge()
        self.assertIn(app["id"], self.cloud.collections[APP])

    def test_existing_app_requires_fresh_approval_and_survives_removal(self):
        url = HOST + "/access/s/example/mcp"
        existing = self.cloud.call(
            "POST",
            APP,
            {
                "name": "existing",
                "type": "self_hosted",
                "domain": url,
                "policies": [],
                "session_duration": "4h",
            },
        )
        self.targets = {"id1": "oauth"}
        while True:
            result = self.step()
            if result["status"] == "review":
                if existing["id"] in result["message"]:
                    break
                self.step(approval=result["review"])
            else:
                self.assertEqual(result["status"], "progress")
        self.cloud.collections[APP][existing["id"]]["session_duration"] = "2h"
        changed = self.step(approval=result["review"])
        self.assertNotEqual(changed["review"], result["review"])
        self.converge()
        self.assertEqual(
            self.cloud.collections[APP][existing["id"]]["session_duration"], "2h"
        )
        self.targets.clear()
        self.converge()
        self.assertIn(existing["id"], self.cloud.collections[APP])

    def test_adopted_replacement_of_created_application_survives_removal(self):
        self.targets = {"id1": "oauth"}
        self.converge()
        created, = self.cloud.collections[APP].values()
        self.cloud.call("DELETE", APP + "/" + created["id"])
        replacement = self.cloud.call("POST", APP, {
            "name": "Administrator replacement", "type": "self_hosted",
            "domain": created["domain"], "policies": [],
        })
        review = self.step()
        self.assertIn(replacement["id"], review["message"])
        self.assertEqual(review["status"], "review")
        self.converge()
        self.targets.clear()
        self.converge()
        self.assertIn(replacement["id"], self.cloud.collections[APP])

    def test_application_preview_identifies_changed_oauth_fields_and_redacts_redirects(self):
        self.targets = {"id1": "oauth"}
        self.converge()
        app, = self.cloud.collections[APP].values()
        oauth = app["oauth_configuration"]
        oauth["enabled"] = False
        oauth["dynamic_client_registration"]["allowed_uris"] = [
            "https://client.example.test/callback?state=private-fixture-value",
        ]
        app["read_service_tokens_from_header"] = "X-Previous"
        review = self.step("preview")
        changes = "\n".join(review["preview"])
        self.assertIn(app["id"], changes)
        self.assertIn("Managed OAuth enabled: off → on", changes)
        self.assertIn("Allowed redirect URIs: 1 removed, 1 added", changes)
        self.assertIn("Service credential header: configured → unset", changes)
        self.assertNotIn("Policy links:", changes)
        self.assertNotIn("private-fixture-value", json.dumps(review))
        self.assertNotIn(CONFIG["redirects"], changes)

    def test_conflicting_native_app_and_dns_block_without_replacing(self):
        self.cloud.call(
            "POST",
            DNS,
            {"name": HOST, "type": "A", "content": "192.0.2.1", "proxied": True},
        )
        for _ in range(5):
            result = self.step()
            if result["status"] == "review":
                self.step(approval=result["review"])
            if result["status"] == "blocked":
                break
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(len(self.cloud.collections[DNS]), 1)
        self.cloud.collections[DNS].clear()
        self.cloud.call(
            "POST",
            APP,
            {"name": "global", "domain": HOST, "type": "self_hosted", "policies": []},
        )
        for _ in range(12):
            result = self.step()
            if result["status"] == "blocked":
                break
        self.assertIn("native bearer path", result["message"])

    def global_app(self, domain=HOST):
        return self.cloud.call(
            "POST", APP, {"name": "global", "domain": domain, "type": "self_hosted", "policies": []}
        )

    def converge_to_exposure(self):
        approval = ""
        for _ in range(35):
            result = self.step(approval=approval)
            if result.get("exposure"):
                return result
            self.assertIn(result["status"], ("review", "progress"), result["message"])
            approval = result.get("review", "")
        self.fail("No exposure review")

    def test_bypass_mode_exempts_only_the_native_path_after_an_exposure_review(self):
        broad = self.global_app()
        self.targets = {"id1": "bypass"}
        review = self.converge_to_exposure()
        self.assertEqual(review["status"], "review")
        self.assertEqual(review["exposure"], ["/s/example/mcp"])
        self.assertIn(broad["id"], review["message"])
        self.assertIn("bearer token becomes its only check", review["message"])
        self.assertEqual(set(self.cloud.collections[APP]), {broad["id"]})
        # Preview repeats the same review without writing anything.
        writes = len(self.cloud.writes)
        self.assertEqual(self.step("preview")["review"], review["review"])
        self.assertEqual(len(self.cloud.writes), writes)
        self.step(approval=review["review"])
        ready = self.converge()
        self.assertEqual(
            ready["endpoints"], [{"path": "/s/example/mcp", "target": "id1", "auth": "bearer"}]
        )
        exempt, = (a for a in self.cloud.collections[APP].values() if a["id"] != broad["id"])
        self.assertEqual(exempt["domain"], HOST + "/s/example/mcp")
        policy = self.cloud.collections[POLICY][exempt["policies"][0]]
        self.assertEqual((policy["decision"], policy["include"]), ("bypass", [{"everyone": {}}]))
        self.assertEqual(self.cloud.collections[APP][broad["id"]]["policies"], [])
        writes = len(self.cloud.writes)
        self.assertEqual(self.step()["status"], "ready")
        self.assertEqual(len(self.cloud.writes), writes)

        # Leaving bypass mode reviews the deletion, then the broad app blocks again.
        self.targets = {"id1": "bearer"}
        retire = self.step()
        self.assertEqual(retire["status"], "review")
        self.assertIn("sign-in applies to this path again", retire["message"])
        self.assertFalse(retire.get("exposure"))
        self.step(approval=retire["review"])
        self.assertNotIn(exempt["id"], self.cloud.collections[APP])
        blocked = self.step()
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("Native bearer outside Access", blocked["message"])

    def test_bypass_app_changed_outside_the_plugin_blocks(self):
        self.global_app()
        self.targets = {"id1": "bypass"}
        self.step(approval=self.converge_to_exposure()["review"])
        self.converge()
        exempt, = (a for a in self.cloud.collections[APP].values() if a["name"].startswith("MCP bypass"))
        exempt["policies"] = []
        result = self.step()
        self.assertEqual(result["status"], "blocked")
        self.assertIn(exempt["id"], result["message"])

    def test_bypass_refuses_an_administrator_app_on_the_exact_path(self):
        self.global_app(HOST + "/s/example/mcp")
        self.targets = {"id1": "bypass"}
        approval = ""
        for _ in range(20):
            result = self.step(approval=approval)
            approval = result.get("review", "")
            self.assertFalse(result.get("exposure"))
            if result["status"] == "blocked":
                break
        self.assertIn("exact native path", result["message"])

    def bypass_ready(self):
        broad = self.global_app()
        self.targets = {"id1": "bypass"}
        self.step(approval=self.converge_to_exposure()["review"])
        self.converge()
        exempt, = (a for a in self.cloud.collections[APP].values() if a["name"].startswith("MCP bypass"))
        return broad, exempt

    def test_owned_bypass_is_verified_after_the_broad_app_goes(self):
        broad, exempt = self.bypass_ready()
        del self.cloud.collections[APP][broad["id"]]
        exempt["policies"] = []
        result = self.step()
        self.assertEqual(result["status"], "blocked")
        self.assertIn(exempt["id"], result["message"])

    def test_bypass_policy_with_added_exclusions_blocks(self):
        _, exempt = self.bypass_ready()
        self.cloud.collections[POLICY][exempt["policies"][0]]["exclude"] = [{"everyone": {}}]
        result = self.step()
        self.assertEqual(result["status"], "blocked")
        self.assertIn("require or exclude", result["message"])

    def test_interrupted_bypass_create_is_adopted_after_a_review(self):
        self.global_app()
        self.targets = {"id1": "bypass"}
        original = self.cloud.call

        def interrupt(method, path, body=None):
            result = original(method, path, body)
            if method == "POST" and path == APP and body["name"].startswith("MCP bypass"):
                raise plugin.Stop("retry", "Connection interrupted after application creation")
            return result

        with patch.object(self.cloud, "call", side_effect=interrupt):
            approval = ""
            for _ in range(20):
                step = self.step(approval=approval)
                approval = step.get("review", "")
                if step["status"] == "retry":
                    break
            self.assertEqual(step["status"], "retry")
        resumed = self.step()
        self.assertEqual(resumed["status"], "review")
        self.assertIn("interrupted create", resumed["message"])
        self.assertEqual(resumed["exposure"], ["/s/example/mcp"])
        self.step(approval=resumed["review"])
        self.converge()
        self.assertEqual(sum(a["name"].startswith("MCP bypass") for a in self.cloud.collections[APP].values()), 1)

    def test_renamed_endpoint_moves_its_bypass_after_a_review(self):
        _, exempt = self.bypass_ready()
        self.registry["id1"] = {"path": "/s/renamed/mcp"}
        moved = self.step()
        self.assertEqual(moved["status"], "review")
        self.assertIn("Move Access bypass application", moved["message"])
        self.assertEqual(moved["exposure"], ["/s/renamed/mcp"])
        self.step(approval=moved["review"])
        self.converge()
        self.assertEqual(plugin.addresses(self.cloud.collections[APP][exempt["id"]]), [HOST + "/s/renamed/mcp"])

    def test_interrupted_bypass_move_can_still_be_retired(self):
        _, exempt = self.bypass_ready()
        self.registry["id1"] = {"path": "/s/renamed/mcp"}
        moved = self.step()
        original = self.cloud.call

        def interrupt(method, path, body=None):
            result = original(method, path, body)
            if method == "PUT" and path.endswith(exempt["id"]):
                raise plugin.Stop("retry", "Connection interrupted after the move")
            return result

        with patch.object(self.cloud, "call", side_effect=interrupt):
            self.assertEqual(self.step(approval=moved["review"])["status"], "retry")
        self.converge()
        self.targets = {"id1": "bearer"}
        retire = self.step()
        self.assertEqual(retire["status"], "review", retire["message"])
        self.step(approval=retire["review"])
        self.assertNotIn(exempt["id"], self.cloud.collections[APP])

    def test_retained_adopted_app_still_blocks_a_native_bearer_path(self):
        admin = self.global_app(HOST + "/access/s/example/mcp")
        self.targets = {"id1": "oauth"}
        self.converge()
        self.cloud.collections[APP][admin["id"]]["destinations"] = [{"type": "public", "uri": HOST}]
        self.targets = {"id1": "bearer"}
        approval = ""
        for _ in range(10):
            result = self.step(approval=approval)
            approval = result.get("review", "")
            if result["status"] in ("blocked", "ready"):
                break
        self.assertEqual(result["status"], "blocked")
        self.assertIn("native bearer path", result["message"])

    def test_bypass_without_a_covering_app_creates_nothing(self):
        self.targets = {"id1": "bypass"}
        ready = self.converge()
        self.assertEqual([e["path"] for e in ready["endpoints"]], ["/s/example/mcp"])
        self.assertEqual(self.cloud.collections[APP], {})

    def portal_mode(self, *targets):
        self.config["portalHost"] = PORTAL
        self.targets = dict.fromkeys(targets or self.registry, "portal")

    def test_portal_publishes_bearer_routes_behind_a_signed_in_portal(self):
        self.portal_mode()
        preview = self.step("preview")
        self.assertIn(f"MCP portal · https://{PORTAL}/mcp serves /s/example/mcp", preview["preview"])
        self.assertEqual((self.state, self.cloud.writes), ({}, []))
        ready = self.converge()
        self.assertEqual(
            {(e["path"], e["auth"]) for e in ready["endpoints"]},
            {("/s/example/mcp", "bearer"), ("/g/lab/mcp", "bearer")},
        )
        self.assertEqual(ready["recipes"], {"MCP portal OAuth": plugin.recipe(f"https://{PORTAL}/mcp")})
        self.assertIn("hasn't loaded tools for example, group-lab yet.", ready["message"])
        self.assertEqual(self.cloud.credentials, {"example": PORTAL_TOKEN, "group-lab": PORTAL_TOKEN})
        self.assertNotIn(PORTAL_TOKEN, json.dumps([ready, self.state]))
        portal, = self.cloud.collections[PORTALS].values()
        self.assertEqual(
            sorted(portal["servers"], key=lambda s: s["server_id"]),
            [{"server_id": "example", "on_behalf": False}, {"server_id": "group-lab", "on_behalf": False}],
        )
        apps = {plugin.addresses(a)[0]: a for a in self.cloud.collections[APP].values()}
        self.assertEqual(set(apps), {PORTAL, "mcp-server:example", "mcp-server:group-lab"})
        self.assertEqual(apps[PORTAL]["type"], "mcp_portal")
        self.assertTrue(apps[PORTAL]["oauth_configuration"]["enabled"])
        for app in apps.values():
            policy, = (self.cloud.collections[POLICY][p] for p in app["policies"])
            self.assertEqual(policy["decision"], "allow")
        # The hostname starts resolving only once everything guarding it exists.
        self.assertEqual(self.cloud.writes[-1], ("POST", DNS))
        records = {r["name"]: r["content"] for r in self.cloud.collections[DNS].values()}
        self.assertEqual(records[PORTAL], "gateway.agents.cloudflare.com")
        self.assertTrue(ready["followUp"])
        self.step("published")
        self.assertEqual(sorted(self.cloud.synced), ["example", "group-lab"])
        # Real responses expand policy links into objects.
        for app in self.cloud.collections[APP].values():
            app["policies"] = [{"id": p, "precedence": 1} for p in app["policies"]]
        writes = len(self.cloud.writes)
        settled = self.step()
        self.assertNotIn("hasn't loaded", settled["message"])
        self.assertFalse(settled["followUp"])
        self.assertEqual(self.step("preview")["status"], "ready")
        self.assertEqual(len(self.cloud.writes), writes)

    def test_changed_tools_are_synced_once(self):
        self.portal_mode("id1")
        self.registry["id1"]["tools"] = "one"
        self.converge()
        self.step("published")
        self.assertFalse(self.step("preview")["followUp"])
        self.registry["id1"]["tools"] = ""  # Unknown while the server restarts.
        self.assertFalse(self.step("preview")["followUp"])
        self.registry["id1"]["tools"] = "two"
        self.assertTrue(self.step("preview")["followUp"])
        self.step("published")
        self.assertFalse(self.step("preview")["followUp"])
        self.assertEqual(self.cloud.synced, ["example", "example"])

    def test_failed_tool_syncs_back_off_and_recover(self):
        self.portal_mode()
        self.converge()
        self.cloud.sync_status = lambda row: "error" if row["id"] == "example" else "ready"
        now = plugin.time.time()
        with patch.object(plugin.time, "time", side_effect=lambda: now):
            outcome = self.step("published")
            self.assertEqual(outcome["status"], "ready")
            # One broken server doesn't hold up the others.
            self.assertEqual(self.cloud.collections[SERVERS]["group-lab"]["status"], "ready")
            waiting = self.step("preview")
            self.assertIn("hasn't loaded tools for example yet", waiting["message"])
            self.assertFalse(waiting["followUp"])
            for _ in range(8):
                now += 3601
                self.assertTrue(self.step("preview")["followUp"])
                self.step("published")
            self.assertLessEqual(self.state["toolSync"]["example"]["retry"], now + 3600)
            self.cloud.sync_status = lambda row: "ready"
            now += 3601
            self.step("published")
            self.assertNotIn("hasn't loaded", self.step("preview")["message"])

    def test_interrupted_or_slow_tool_sync_keeps_its_progress(self):
        self.portal_mode()
        self.converge()

        def unreachable(row):
            raise plugin.Stop("retry", "Timed out")

        self.cloud.sync_status = unreachable
        with patch.object(plugin.time, "monotonic", side_effect=[0, 0, 9]):
            self.assertEqual(self.step("published")["status"], "ready")
        self.assertEqual(len(self.cloud.synced), 1)
        self.assertEqual(self.state["toolSync"][self.cloud.synced[0]]["failures"], 1)
        self.assertTrue(self.step("preview")["followUp"])

    def test_portal_token_rotation_updates_the_stored_credential(self):
        self.portal_mode("id1")
        self.converge()
        self.portal_token = PORTAL_TOKEN + "rotated"
        self.assertEqual(self.step("preview")["status"], "progress")
        self.assertEqual(self.cloud.credentials["example"], PORTAL_TOKEN)
        self.converge()
        self.assertEqual(self.cloud.credentials["example"], self.portal_token)

    def test_portal_keeps_outside_servers_and_overrides(self):
        self.portal_mode()
        self.converge()
        portal, = self.cloud.collections[PORTALS].values()
        tools = [
            {"name": "a", "enabled": False, "portal_enabled": False, "portal_alias": "b", "server_alias": "c"},
            {"name": "inherited", "enabled": True, "server_enabled": True},
        ]
        portal["code_mode"] = "opt_in"
        portal["servers"][0].update(updated_tools=tools, status="ready", on_behalf=True)
        portal["servers"].append({"server_id": "outside", "on_behalf": True, "tools": []})
        self.targets.pop("group:lab:1")
        self.converge()
        portal, = self.cloud.collections[PORTALS].values()
        self.assertEqual(portal["code_mode"], "opt_in")
        by_id = {s["server_id"]: s for s in portal["servers"]}
        self.assertEqual(by_id["outside"], {"server_id": "outside", "on_behalf": True})
        self.assertNotIn("group-lab", by_id)
        self.assertEqual(set(self.cloud.collections[SERVERS]), {"example"})
        self.assertFalse(by_id["example"]["on_behalf"])
        self.targets = {}
        self.converge()
        portal, = self.cloud.collections[PORTALS].values()
        self.assertEqual([s["server_id"] for s in portal["servers"]], ["outside"])
        # The portal still serves someone, so its sign-in stays.
        self.assertEqual([a["type"] for a in self.cloud.collections[APP].values()], ["mcp_portal"])

    def test_portal_overrides_survive_an_update(self):
        entry = {"server_id": "x", "tools": [], "updated_tools": [
            {"name": "a", "enabled": False, "portal_enabled": False, "portal_alias": "b", "server_alias": "c"},
            {"name": "inherited", "enabled": True, "server_enabled": True},
        ]}
        self.assertEqual(plugin.portal_mapping(entry), {
            "server_id": "x", "updated_tools": [{"name": "a", "enabled": False, "alias": "b"}]})

    def test_leaving_portal_mode_deletes_created_resources_after_reviews(self):
        self.portal_mode()
        self.converge()
        self.targets = {}
        review = self.step()
        self.assertEqual(review["status"], "review")
        self.assertIn("Delete plugin-created MCP portal", review["message"])
        self.assertEqual(self.step()["status"], "review")
        self.assertEqual(len(self.cloud.collections[PORTALS]), 1)
        self.assertEqual(self.converge()["endpoints"], [])
        for path in (PORTALS, SERVERS, APP):
            self.assertFalse(self.cloud.collections[path], path)
        self.assertFalse([k for k in self.state["resources"] if k.startswith(("portal", "mcp"))])

    def test_renamed_portal_endpoint_replaces_its_server(self):
        self.portal_mode("id1")
        self.converge()
        self.registry["id1"]["path"] = "/s/My_New/mcp"
        self.converge()
        server, = self.cloud.collections[SERVERS].values()
        self.assertEqual((server["id"], server["hostname"]), ("my-new", f"https://{HOST}/s/My_New/mcp"))
        portal, = self.cloud.collections[PORTALS].values()
        self.assertEqual([s["server_id"] for s in portal["servers"]], ["my-new"])
        self.assertEqual(len(self.cloud.collections[APP]), 2)

    def test_rename_that_keeps_the_server_id_still_moves_the_url(self):
        self.portal_mode("id1")
        self.converge()
        self.registry["id1"]["path"] = "/s/Example/mcp"
        self.converge()
        server, = self.cloud.collections[SERVERS].values()
        self.assertEqual((server["id"], server["hostname"]), ("example", f"https://{HOST}/s/Example/mcp"))
        self.assertEqual(len(self.cloud.collections[APP]), 2)

    def test_adopted_server_is_kept_but_its_created_application_is_retired(self):
        self.portal_mode("id1")
        self.cloud.collections[SERVERS]["example"] = {
            "id": "example", "name": "theirs", "hostname": f"https://{HOST}/s/example/mcp", "auth_type": "bearer"}
        self.converge()
        self.targets = {}
        self.converge()
        self.assertEqual(set(self.cloud.collections[SERVERS]), {"example"})
        self.assertFalse(self.cloud.collections[APP])
        # Nothing unmanaged holds the sign-in policy, so it can still be changed.
        self.targets = {"id1": "oauth"}
        self.config["emails"] = "other@example.test"
        self.converge()

    def test_new_portal_hostname_after_the_old_portal_was_kept(self):
        self.portal_mode("id1")
        self.converge()
        old, = self.cloud.collections[PORTALS].values()
        old["servers"].append({"server_id": "outside", "on_behalf": True})
        self.targets = {}
        self.converge()
        self.portal_mode("id1")
        self.config["portalHost"] = "new.example.test"
        self.converge()
        hosts = sorted(p["hostname"] for p in self.cloud.collections[PORTALS].values())
        self.assertEqual(hosts, ["new.example.test", PORTAL])
        guarded = {plugin.addresses(a)[0] for a in self.cloud.collections[APP].values()}
        self.assertEqual(guarded, {PORTAL, "new.example.test", "mcp-server:example"})

    def test_server_attached_to_another_portal_is_kept(self):
        self.portal_mode("id1")
        self.converge()
        self.cloud.collections[PORTALS]["theirs"] = {
            "id": "theirs", "name": "theirs", "hostname": "other.example.test", "servers": [{"server_id": "example"}]}
        self.targets = {}
        self.converge()
        self.assertEqual(set(self.cloud.collections[SERVERS]), {"example"})
        self.assertEqual(set(self.cloud.collections[PORTALS]), {"theirs"})

    def test_portal_never_takes_over_foreign_resources(self):
        self.portal_mode("id1")
        foreign = {"id": "example", "name": "x", "hostname": "https://else.test/mcp", "auth_type": "bearer"}
        cases = [
            (SERVERS, foreign, "already used"),
            (PORTALS, {"id": "theirs", "name": "x", "hostname": PORTAL, "servers": []}, "Another MCP portal"),
            (APP, {"id": "c" * 32, "type": "self_hosted", "domain": PORTAL, "policies": []}, "another type"),
            (DNS, {"id": "d" * 32, "type": "A", "name": PORTAL, "content": "192.0.2.1"}, "different record"),
        ]
        for path, row, message in cases:
            with self.subTest(path):
                self.setUp()
                self.portal_mode("id1")
                self.cloud.collections[path][row["id"]] = dict(row)
                approval = ""
                for _ in range(35):
                    result = self.step(approval=approval)
                    if result["status"] in ("blocked", "ready"):
                        break
                    approval = result.get("review", "")
                self.assertEqual(result["status"], "blocked")
                self.assertIn(message, result["message"])
                self.assertEqual(self.cloud.collections[path][row["id"]], row)

    def test_interrupted_portal_creates_are_recovered(self):
        for lost in (SERVERS, PORTALS, APP):
            with self.subTest(lost):
                self.setUp()
                self.portal_mode("id1")
                original, dropped = self.cloud.call, []

                def interrupt(method, path, body=None, original=original, dropped=dropped, lost=lost):
                    result = original(method, path, body)
                    if method == "POST" and path == lost and not dropped:
                        dropped.append(path)
                        raise plugin.Stop("retry", "Connection interrupted")
                    return result

                with patch.object(self.cloud, "call", side_effect=interrupt):
                    approval = ""
                    for _ in range(35):
                        result = self.step(approval=approval)
                        if result["status"] == "ready":
                            break
                        approval = result.get("review", "")
                self.assertEqual(result["status"], "ready")
                self.assertEqual(len(self.cloud.collections[SERVERS]), 1)
                self.assertEqual(len(self.cloud.collections[PORTALS]), 1)
                self.assertEqual(len(self.cloud.collections[APP]), 2)
                self.targets = {}
                self.converge()
                for path in (SERVERS, PORTALS, APP):
                    self.assertFalse(self.cloud.collections[path], path)

    def test_administrator_policy_on_a_portal_application_needs_a_review(self):
        self.portal_mode("id1")
        self.converge()
        app = next(a for a in self.cloud.collections[APP].values() if a["type"] == "mcp_portal")
        app["policies"].append("e" * 32)
        review = self.step()
        self.assertEqual(review["status"], "review")
        self.assertIn("e" * 32, review["message"])
        self.converge()
        self.assertNotIn("e" * 32, self.cloud.collections[APP][app["id"]]["policies"])

    def test_portal_with_a_service_token(self):
        self.portal_mode("id1")
        self.config["newToken"] = "bot"
        ready = self.converge()
        self.assertIn("MCP portal Service Auth", ready["recipes"])
        for app in self.cloud.collections[APP].values():
            decisions = {self.cloud.collections[POLICY][p]["decision"] for p in app["policies"]}
            self.assertEqual(decisions, {"allow", "non_identity"})

    def test_portal_configuration_errors_stop_before_portal_writes(self):
        cases = [
            (dict(portalHost=""), PORTAL_TOKEN, "Enter a portal hostname"),
            (dict(portalHost=HOST), PORTAL_TOKEN, "its own hostname"),
            (dict(portalHost="portal.other.test"), PORTAL_TOKEN, "subdomain of example.test"),
            (dict(), "cloudflare-token", "starts with mcpe_"),
            (dict(), "", "starts with mcpe_"),
        ]
        for config, token, message in cases:
            with self.subTest(message=message, config=config):
                self.setUp()
                self.portal_mode("id1")
                self.config.update(config)
                self.portal_token = token
                for _ in range(12):
                    result = self.step(approval=self.step("preview").get("review", ""))
                    if result["status"] == "blocked":
                        break
                self.assertIn(message, result["message"])
                self.assertFalse(self.cloud.collections[SERVERS])
        self.setUp()
        self.portal_mode()
        self.registry["group:lab:1"]["path"] = "/s/group_lab/mcp"
        self.registry["id1"]["path"] = "/g/lab/mcp"
        for _ in range(12):
            result = self.step(approval=self.step("preview").get("review", ""))
            if result["status"] == "blocked":
                break
        self.assertIn("share one MCP server ID", result["message"])

    def test_published_portal_hostname_is_fixed(self):
        self.portal_mode("id1")
        self.converge()
        self.config["portalHost"] = "new.example.test"
        self.assertIn("is fixed", self.step()["message"])

    def test_portal_api_is_untouched_without_portal_mode(self):
        original = self.cloud.listing

        def listing(path, **params):
            self.assertNotIn("ai-controls", path)
            return original(path, **params)

        with patch.object(self.cloud, "listing", side_effect=listing):
            self.converge()

    def test_service_credential_and_one_time_output(self):
        self.config.update(newToken="batch", singleHeader="X-Machine-Credentials")
        approval = ""
        issued = []
        for _ in range(35):
            result = self.step(approval=approval)
            approval = result.get("review", "")
            if result.get("outputs"):
                issued.extend(result["outputs"].values())
            if result["status"] == "ready":
                break
        self.assertEqual(result["status"], "ready")
        self.assertEqual(len(issued), 1)
        self.assertNotIn("fixture-secret", json.dumps(result))
        self.assertTrue(any("single header" in k for k in result["recipes"]))
        token = next(iter(self.cloud.collections[TOKEN].values()))
        self.assertTrue(
            any(
                token["client_id"]
                in e.get("assertion", {}).get("identities", {}).get("common_name", [])
                for e in result["endpoints"]
            )
        )
        self.config.update(newToken="", revokeToken=token["id"])
        self.converge()
        self.assertFalse(self.cloud.collections[TOKEN])

    def test_interrupted_service_token_issuance_never_reissues_a_one_time_secret(self):
        self.targets = {"id1": "oauth"}
        self.converge()
        self.config["newToken"] = "rotation"
        consent = self.step()
        self.assertEqual(consent["status"], "review")
        prepared = self.step(approval=consent["review"])
        self.assertFalse(self.cloud.collections[TOKEN], "Approval must checkpoint before issuing a token")
        self.assertTrue(prepared["continuation"])
        checkpoint = self.state
        issued = self.step()
        self.assertEqual(len(issued["outputs"]), 1)
        self.state = checkpoint
        original = self.cloud.listing
        with patch.object(self.cloud, "listing", side_effect=lambda path, **q: [] if path == TOKEN else original(path, **q)):
            uncertain = self.step(approval=consent["review"])
            self.assertEqual(uncertain["status"], "review")
            self.assertIn("previous create", uncertain["message"].lower())
        recovered = self.step()
        self.assertEqual(recovered["status"], "review")
        self.assertIn("one-time secret", recovered["message"].lower())
        self.assertFalse(recovered.get("outputs"))
        self.converge()
        self.assertEqual(len(self.cloud.collections[TOKEN]), 1)

    def test_service_token_adoption_tracks_the_reviewed_client_identity(self):
        self.targets = {"id1": "oauth"}
        self.converge()
        token = self.cloud.call("POST", TOKEN, {"name": "automation"})
        self.config["serviceToken"] = token["id"]
        review = self.step()
        self.assertEqual(review["status"], "review")
        self.cloud.collections[TOKEN][token["id"]]["client_id"] = "replacement.access"
        changed = self.step(approval=review["review"])
        self.assertEqual(changed["status"], "review")
        self.assertNotEqual(changed["review"], review["review"])
        self.assertIn(token["id"], changed["message"])
        self.assertNotIn("replacement.access", json.dumps(changed))

    def test_retry_after_remote_create_before_checkpoint_needs_adoption(self):
        self.targets = {"id1": "oauth"}
        original = self.cloud.call

        def interrupt(method, path, body=None):
            result = original(method, path, body)
            if method == "POST" and path == APP:
                raise plugin.Stop(
                    "retry", "Connection interrupted after application creation"
                )
            return result

        with patch.object(self.cloud, "call", side_effect=interrupt):
            approval = ""
            for _ in range(15):
                step = self.step(approval=approval)
                approval = step.get("review", "")
                if step["status"] == "retry":
                    break
            self.assertEqual(step["status"], "retry")
        self.assertEqual(len(self.cloud.collections[APP]), 1)
        resumed = self.step()
        self.assertEqual(resumed["status"], "review")
        self.assertIn("Adopt application", resumed["message"])
        self.converge()
        self.assertEqual(len(self.cloud.collections[APP]), 1)

    def teardown(self):
        """Approve the one review, then run to the end."""
        review = self.step("teardown")
        self.assertEqual(review["status"], "review", review["message"])
        writes = len(self.cloud.writes)
        self.assertEqual(self.step("teardown")["status"], "review")
        self.assertEqual(len(self.cloud.writes), writes)
        result = self.step("teardown", approval=review["review"])
        for _ in range(35):
            if result["status"] != "progress":
                return review, result
            result = self.step("teardown")
        self.fail("Teardown did not finish")

    def test_teardown_removes_everything_the_plugin_created(self):
        before = json.dumps(self.cloud.config["config"])
        self.targets = {"id1": "portal", "group:lab:1": "both"}
        self.config.update(portalHost=PORTAL, newToken="robot")
        self.converge()
        self.assertTrue(all(self.cloud.collections.values()))
        review, result = self.teardown()
        self.assertEqual(result["status"], "ready")
        self.assertFalse(any("Keep" in line for line in review["preview"]), review["preview"])
        self.assertEqual({k: len(v) for k, v in self.cloud.collections.items()}, dict.fromkeys(self.cloud.collections, 0))
        self.assertEqual(json.dumps(self.cloud.config["config"]), before)
        # The public route goes before anything that protects it.
        self.assertTrue(review["preview"][0].startswith("Delete · Tunnel route"))
        # Publishing again starts over, and the old approval doesn't carry into the next removal.
        self.converge()
        self.assertEqual(self.step("teardown")["status"], "review")

    def test_teardown_keeps_adopted_and_shared_resources(self):
        self.targets = {"id1": "portal"}
        self.config["portalHost"] = PORTAL
        self.converge()
        cloud = self.cloud.collections
        cloud[SERVERS]["outside"] = {"id": "outside", "name": "o", "hostname": "https://o.example/mcp", "auth_type": "none"}
        portal = next(iter(cloud[PORTALS].values()))
        portal["servers"].append({"server_id": "outside"})
        policy = self.state["resources"]["human"]["id"]
        cloud[APP]["other"] = {"id": "0" * 32, "type": "self_hosted", "domain": "other.example.test", "policies": [policy]}
        review, result = self.teardown()
        self.assertEqual(result["status"], "ready")
        self.assertEqual([s["server_id"] for s in next(iter(cloud[PORTALS].values()))["servers"]], ["outside"])
        self.assertEqual(set(cloud[SERVERS]), {"outside"})
        self.assertIn(policy, cloud[POLICY])
        self.assertEqual([d["name"] for d in cloud[DNS].values()], [PORTAL])
        self.assertIn(PORTAL, [a["domain"] for a in cloud[APP].values() if "domain" in a])
        self.assertTrue(any(line.startswith("Keep · MCP portal") for line in review["preview"]))

    def test_teardown_asks_again_when_something_changed_after_the_approval(self):
        self.converge()
        review = self.step("teardown")
        self.assertEqual(self.step("teardown", approval=review["review"])["status"], "progress")
        next(iter(self.cloud.collections[APP].values()))["session_duration"] = "1h"
        self.assertEqual(self.step("teardown")["status"], "review")

    def test_tunnel_review_shows_managed_ingress_fields_and_hides_previous_origin_details(self):
        self.cloud.config["config"]["ingress"].insert(0, {
            "hostname": HOST, "service": "http://old.example.test/private-origin-value",
            "originRequest": {"httpHostHeader": "old.internal"},
        })
        result = self.step()
        changes = "\n".join(result["preview"])
        self.assertIn(CONFIG["tunnel"] + " · Origin service:", changes)
        self.assertIn(CONFIG["tunnel"] + " · Origin Host header:", changes)
        self.assertNotIn("private-origin-value", json.dumps(result))
        self.assertNotIn("old.internal", changes)

    def test_full_endpoint_preview_fits_the_controller_contract_with_field_changes(self):
        self.registry = {str(i): {"path": f"/s/server-{i}/mcp"} for i in range(256)}
        self.targets = {target: "both" for target in self.registry}
        result = self.step("preview")
        self.assertLessEqual(len(result["preview"]), 512)
        self.assertTrue(any("Origin service" in line for line in result["preview"]))
        self.assertIn("more public endpoints", result["preview"][-1])

    def test_owned_dns_repair_preview_shows_changed_fields(self):
        self.converge()
        record, = self.cloud.collections[DNS].values()
        record.update(content="private-cname.example.test", proxied=False)
        result = self.step("preview")
        changes = "\n".join(result["preview"])
        self.assertIn(record["id"] + " · CNAME target:", changes)
        self.assertIn(record["id"] + " · Proxied: off → on", changes)
        self.assertNotIn("private-cname.example.test", changes)

    def test_policy_preview_reports_changed_selectors_without_disclosing_identities(self):
        self.converge()
        policy, = self.cloud.collections[POLICY].values()
        self.config["emails"] = "new-identity@example.test"
        preview = self.step("preview")
        changes = "\n".join(preview["preview"])
        self.assertIn("Policy " + policy["id"] + " · Include selectors: 1 removed, 1 added", changes)
        self.assertNotIn("new-identity@example.test", changes)
        self.assertNotIn(CONFIG["emails"], changes)

    def test_prepared_create_is_not_replayed_while_inventory_lags(self):
        self.targets = {"id1": "oauth"}
        for _ in range(25):
            step = self.step()
            if step["status"] == "review":
                step = self.step(approval=step["review"])
            if step.get("continuation") and "application" in step["message"].lower():
                break
            self.assertNotEqual(step["status"], "ready", "Application created without a durable intent")
        self.assertTrue(step["continuation"])
        self.assertFalse(self.cloud.collections[APP])
        # The external create succeeded, but its worker response was lost.
        checkpoint = self.state
        self.step()
        self.state = checkpoint
        original = self.cloud.listing
        with patch.object(self.cloud, "listing", side_effect=lambda path, **q: [] if path == APP else original(path, **q)):
            uncertain = self.step()
            self.assertEqual(uncertain["status"], "review")
            self.assertIn("previous create", uncertain["message"].lower())
            self.assertEqual(len(self.cloud.collections[APP]), 1)
        self.assertIn("Adopt application", self.step()["message"])
        self.converge()
        self.assertEqual(len(self.cloud.collections[APP]), 1)

    def test_shared_policy_is_preserved(self):
        self.converge()
        policy = next(iter(self.cloud.collections[POLICY].values()))
        policy["require"] = [{"group": {"id": "admin-maintained"}}]
        self.cloud.call(
            "POST",
            APP,
            {
                "name": "unrelated",
                "domain": "another.example.test",
                "type": "self_hosted",
                "policies": [policy["id"]],
            },
        )
        self.config["emails"] = "different@example.test"
        result = self.step()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(policy["require"], [{"group": {"id": "admin-maintained"}}])


class AccountDiscovery(unittest.TestCase):
    def discover(self, cloud, config):
        with patch.object(plugin, "Cloudflare", return_value=cloud):
            return plugin.reconcile("discover", "", config, {}, {}, {}, "", {"apiToken": "fixture"})

    def test_read_only_options_are_scoped_and_never_include_token_secrets(self):
        cloud = FakeCloud()
        cloud.collections[TOKEN]["id1"] = {"id": "id1", "name": "CI", "client_secret": "hidden"}
        self.assertEqual(self.discover(cloud, {})["choices"], {"account": {CONFIG["account"]: "Example account"}})
        result = self.discover(cloud, {"account": CONFIG["account"]})
        self.assertEqual(result["choices"]["serviceToken"], {"id1": "CI"})
        self.assertEqual(result["choices"]["zone"], {CONFIG["zone"]: "example.test"})
        self.assertEqual(result["choices"]["team"], {CONFIG["team"]: CONFIG["team"]})
        self.assertNotIn("hidden", json.dumps(result))
        self.assertEqual((cloud.writes, result["state"]), ([], {}))

    def test_denied_list_preserves_other_options_and_invalid_credentials_fail(self):
        cloud = FakeCloud()
        original = cloud.listing

        def limited(path, **params):
            if path == "/zones":
                raise plugin.Stop("blocked", "denied", http_status=403)
            return original(path, **params)

        with patch.object(cloud, "listing", side_effect=limited):
            result = self.discover(cloud, CONFIG)
            self.assertEqual(result["choices"]["zone"], {})
            self.assertIn(CONFIG["tunnel"], result["choices"]["tunnel"])
            self.assertIn("DNS zones", result["message"])
        with patch.object(cloud, "listing", side_effect=plugin.Stop("blocked", "Check credential", http_status=401)):
            rejected = self.discover(cloud, {})
            self.assertEqual(rejected["status"], "blocked")
            self.assertIn("didn't accept this credential", rejected["message"])

    def test_an_account_outside_the_returned_list_has_no_dependent_options(self):
        result = self.discover(FakeCloud(), {"account": "c" * 32})
        self.assertEqual(set(result["choices"]), {"account"})

    def test_hostname_candidates_only_include_selected_zone_web_records(self):
        cloud = FakeCloud()
        cloud.collections[DNS] = {str(i): {"name": name, "type": typ}
                                  for i, (name, typ) in enumerate([
                                      (HOST, "CNAME"), ("example.test", "A"), ("outside.test", "A"),
                                      ("*.example.test", "A"), ("private.example.test", "TXT")])}
        choices = self.discover(cloud, CONFIG)["choices"]
        self.assertEqual(set(choices["publicHostname"]), {HOST, "example.test"})
        self.assertFalse(cloud.writes)

    def test_origin_choices_come_from_the_selected_tunnel_routes(self):
        cloud = FakeCloud()
        cloud.config["config"]["ingress"].insert(0, {"hostname": "a.example.test", "service": "https://user:pw@secret:1"})
        cloud.config["config"]["ingress"].insert(0, {"hostname": "b.example.test", "service": "http://other:9000/x"})
        choices = self.discover(cloud, CONFIG)["choices"]
        self.assertEqual(choices["origin"], {"http://other:9000": "http://other:9000"})
        self.assertNotIn("origin", self.discover(cloud, {**CONFIG, "tunnel": "d" * 32})["choices"])
        self.assertFalse(cloud.writes)

    def test_management_auth_headers(self):
        for credential in ("scoped-token", "oauth-grant"):
            self.assertEqual(plugin.Cloudflare(credential).headers, {"Authorization": "Bearer " + credential})
        self.assertEqual(plugin.Cloudflare("admin@example.test:abc123").headers,
                         {"X-Auth-Email": "admin@example.test", "X-Auth-Key": "abc123"})
        with self.assertRaises(plugin.Stop):
            plugin.Cloudflare("bad:credential")
