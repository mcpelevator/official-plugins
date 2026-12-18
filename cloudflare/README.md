# Cloudflare Tunnel and Access for mcpelevator

This standalone plugin publishes selected MCP endpoints through one existing remotely managed tunnel and one public hostname. The same supervised server or group serves both URLs. Install it on a gateway that supports `exposure.controller@1` with `continuationVersion: 1` for single-use create operations and `exposureReviewVersion: 1` for confirmed Access exemptions. It also adds `ui.menu@1` entries: **Cloudflare** in the sidebar's Instance section, **Publish through Cloudflare** in each server's **More** menu, and command palette entries to resynchronize, preview changes or open Cloudflare Zero Trust. Its manifest, implementation, version, tests and build are in this directory. The stock container image copies only the host backend and frontend.

## Install

1. Open **Settings → Plugins → Install from GitHub**, enter `mcpelevator/official-plugins`, choose **Find plugins**, and select **org.mcpelevator/cloudflare**. [Install manifest](plugin.yml)
2. Stage the plugin, compare its digest and six requested grants, and review that its worker runs with the gateway OS identity. For offline use, run `./pack cloudflare` from the repository root and mount `dist/cloudflare/plugin.mcpe.json` read-only as `<MCPE_DATA_DIR>/plugins/org.mcpelevator/cloudflare.json`.
3. Choose **Approve and enable**, then **Manage integration**. Use loopback or a separate management origin throughout setup.
4. In **Connection**, choose **Connect with Cloudflare** after entering your OAuth client ID, or enter a scoped API token and choose **Connect with credential**. For a legacy Global API key, enter the account email and key together as `email:key` in the same protected field. The gateway returns to the integration after OAuth. Choose your **Cloudflare account** by name to load its DNS zones, remotely managed tunnels, Access team domain and service tokens. Select the zone, tunnel and team domain. Choose an existing DNS hostname from the selected zone or enter a new public MCP hostname and the origin URL reachable from the tunnel connector. In separate containers the origin is usually the gateway's container DNS name.
5. In **Identity policy**, enter permitted emails and each client's exact callback URI, one per line. The plugin disables unrestricted localhost and loopback redirects. For clients using ephemeral callback ports, verify that the client can use a fixed registered callback. Configure an existing identity provider and run the tunnel connector before publishing.
6. In **Endpoints**, choose a mode for each server or group. Save and review **Synchronization**. Preview and adoption show the resource ID and the managed fields that would change. For example, changing the OAuth redirect list displays the number of URIs removed and added. Identity selectors, callback values, credential headers and previous origin details stay redacted. Approve only after checking them. The worker checkpoints each create before dispatch, then reads the result back on a later pass. Once status is **ready**, copy a recipe.

Saving reserves the hostname immediately and closes all undeclared routes on it, including the dashboard, REST mirrors, and control API. Use a public hostname dedicated to these MCP routes. An existing broader Access app, such as one covering the whole hostname, blocks **Native bearer** and **Both** on that path and keeps the origin closed. Narrow the app yourself, or choose **Native bearer outside Access** for that endpoint. See [Exempt a native path from a broader Access app](#exempt-a-native-path-from-a-broader-access-app).

### Export for an offline gateway

From the root of this publisher repository, the optional SDK export reads `cloudflare/plugin.yml` and embeds the worker it names.

```sh
./pack cloudflare
python3 -m unittest discover -s cloudflare/tests -v
shasum -a 256 dist/cloudflare/plugin.mcpe.json
```

This plugin originated in the [original plugin implementation and qualification suite](https://github.com/mcpelevator/mcpelevator/tree/1beb4ee0e7521f28155c219adf3a4955e694e0a5/integrations/cloudflare). Its YAML, worker, issues and updates live in this repository.

The resulting JSON includes the Python worker and SDK adapter. Installing the JSON requires neither an SDK installation on the gateway nor a Cloudflare dependency in its environment.

### Account discovery in 0.3.0

Use a gateway with support for controller draft discovery and dependent fields. Connect credentials and choose resources before reserving a hostname. Selecting another account clears dependent selections in the form. **Save and reconcile** applies the exposure configuration. Existing adoptions remain pinned to the approved account, tunnel and zone.

The **Identity policy** tab lists service tokens visible in the selected account. The revocation picker lists tokens issued by this installation. **Discover resources** refreshes the options. If a list is empty or read permission is unavailable, enter the ID or team domain manually. Enter the connector's local origin URL, permitted identity emails and client redirect URIs for your deployment.

## Connect a Cloudflare account with OAuth

1. Open **Manage integration → Connection** on the management dashboard. Copy the displayed callback URL, for example `https://admin.example.com/settings/plugin-oauth`. The callback uses the management origin. The public MCP hostname serves only published MCP endpoints.
2. In the Cloudflare dashboard, open **Manage Account → OAuth clients → Create client**. Register the exact callback URL, response type **Code**, grant types **Authorization Code** and **Refresh Token**, and token endpoint authentication **None** (PKCE). A private client works for members of its owning account. A publisher offering a client to other accounts must meet Cloudflare's public-client verification requirements and register each supported callback. This distribution ships without a publisher-owned client ID.
3. Register the scopes shown below. In the plugin, enter the **OAuth client ID**, select the optional permissions needed, then choose **Connect with Cloudflare**. Cloudflare prompts you to select the intended account and consent. Return in the same browser tab. The gateway exchanges the code and refreshes the management credential automatically.
4. Open **Synchronization** and **Discover resources** to confirm the grant can see the selected tunnel. An existing tunnel or Access application still requires separate adoption approval.

| OAuth scope | Use |
| --- | --- |
| `account-settings.read` | List accessible accounts by name |
| `zone.read` | List DNS zones for the selected account |
| `access-org.read` (optional) | Look up the trusted Access team domain |
| `argotunnel.write` | Discover the tunnel and reconcile its configuration |
| `access-app.write`, `access-policy.write` | Manage Access applications and their policies |
| `dns.read` | Check the selected public hostname's DNS record |
| `offline_access` | Keep reconciling after the administrator closes the browser |
| `dns.write` (optional) | Create a missing record or repair a plugin-owned record |
| `access-service-token.read` or `access-service-token.write` (optional) | Select existing service tokens or manage plugin-created service tokens |

For a scoped API token, include Account Settings Read and Zone Read for the intended accounts and zones. Access: Organizations Read and Access: Service Tokens Read enable the corresponding pickers. A Global API key uses the owner's permissions. [Account API](https://developers.cloudflare.com/api/resources/accounts/methods/list/) · [Zone API](https://developers.cloudflare.com/api/resources/zones/methods/list/) · [Access organization API](https://developers.cloudflare.com/api/resources/zero_trust/subresources/organizations/methods/list/)

The scope catalog available to your Cloudflare OAuth client is authoritative. Select optional permissions during client registration as well as in the plugin when using those features. If Cloudflare declines a scope or a resource operation, check the registration and the authorizing user's access to the selected account and zone. OAuth requires no Cloudflare API token or client secret during plugin setup.

The management grant lives encrypted in the gateway. Only the current access token is supplied to the approved worker. A successful OAuth connection replaces a stored static API token. To switch back, enter a scoped API token and save. To revoke the provider grant, use **Manage OAuth authorizations** in the Cloudflare dashboard. Reconnect after revocation, a rejected refresh, or a plugin package change. On a temporary token endpoint failure the gateway closes unverified routes and retries. If consent was denied or an in-progress browser flow was interrupted by a restart, start **Connect with Cloudflare** again.

Cloudflare account OAuth authorizes the plugin to call management APIs. Managed OAuth on `/access/…/mcp` authorizes an MCP client to call a published server. They have separate clients, permissions, credentials and redirect URIs.

[Register a Cloudflare OAuth client](https://developers.cloudflare.com/fundamentals/oauth/create-an-oauth-client/) · [OAuth endpoints](https://developers.cloudflare.com/fundamentals/oauth/integrate-with-cloudflare/) · [Review or revoke authorizations](https://developers.cloudflare.com/fundamentals/oauth/authorizing-an-application/)

## Account permissions

For the static credential option, use a scoped API token restricted to the selected account and zone. It goes to the plugin's credential field. Tunnel connector tokens, client service tokens, native MCP tokens and the Cloudflare API token have different purposes.

| Operation | Minimum applicable permission |
| --- | --- |
| Discover remotely managed tunnels and read ingress | Account Cloudflare Tunnel Read or the corresponding cloudflared connector read permission |
| Manage selected tunnel ingress | Account Cloudflare Tunnel Write or Cloudflare One Connector cloudflared Write |
| Discover and manage Access apps and reusable policies | Account Access Apps and Policies Write, or equivalent separate Apps and Policies permissions |
| Verify an existing proxied CNAME | Selected zone DNS Read |
| Create a missing CNAME or repair a plugin-created record | Selected zone DNS Write |
| Select a pre-existing service token | Account Access Service Tokens Read |
| Issue or revoke a plugin-created service token | Account Access Service Tokens Write |

A token with read-only DNS access works when the correct proxied CNAME already exists. The integration uses the supplied zone ID. It does not need permission to list all zones or modify identity providers. Optional token discovery gracefully omits its selector when the API lacks service-token read access. [Tunnel configuration](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/configurations/methods/update/) · [Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/) · [Service credentials](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)

## Connect clients on one hostname

| Mode | Native path | Managed path |
| --- | --- | --- |
| Private | Closed | Closed |
| Native bearer | `/s/example/mcp` | Closed |
| Managed OAuth | Closed | `/access/s/example/mcp` |
| Both | `/s/example/mcp` | `/access/s/example/mcp` |
| Native bearer outside Access | `/s/example/mcp`, exempt from broader Access apps | Closed |

Replace `/s/example` with `/g/team` for a group. Private controls the direct public endpoint. An explicitly published group can serve its eligible members through its own authenticated endpoint. Manage group membership as part of its access policy.

| Client supports | Settings |
| --- | --- |
| Managed OAuth with resource indicators and a registered redirect URI | Enter `https://mcp.example.com/access/s/example/mcp`. The client follows Access discovery, browser sign-in and token refresh. |
| Native bearer token | Enter `https://mcp.example.com/s/example/mcp` and send `Authorization: Bearer <MCPE_TOKEN>`. Scope a server token to its server ID, or a group token to `group:<name>`. |
| Two custom headers | Use the Access URL. Send `CF-Access-Client-Id` and `CF-Access-Client-Secret` on every request. |
| One raw custom header | Configure the same dedicated header on the app and client. Send the JSON value `{"cf-access-client-id":"<ID>","cf-access-client-secret":"<SECRET>"}`. An explicit `Authorization` single-header setting also requires sending raw JSON. |
| A fixed `Bearer <value>` field only, such as the claude.ai **API key** sign-in | Use the native endpoint and a scoped mcpelevator bearer token. A fixed Bearer prefix cannot carry the raw service-credential JSON. If an Access app covers the whole hostname, choose **Native bearer outside Access**. |

The client sends service credentials to Cloudflare on the inbound connection. Its Service Auth policy names the selected token. The origin verifies Cloudflare's signed app assertion and the allowed `common_name`. A human identity must carry an allowed email. Machine credentials never go to the MCP upstream. Client recipes use placeholders. Paste credentials into the client's protected secret store using syntax that client supports. [Application token claims](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/) · [Service-token headers](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)

To issue a token, enter a fresh name and approve issuance. Retrieve its client ID and secret once from Synchronization and save both. A new token lasts 720 hours. To rotate, choose a fresh name, approve the replacement, update clients, and optionally enter the old token ID for separately approved revocation. A token selected from another administrator is retained. If issuance is interrupted, discovery looks for the token before any retry. If the token is visible, review adoption. Choose a new name to replace a lost one-time secret. If discovery finds nothing after an interrupted create, check the Cloudflare account and audit log before approving another attempt. Ordinary reconciliation keeps the previous attempt pending.

## Exempt a native path from a broader Access app

Choose **Native bearer outside Access** for an endpoint when an Access app you manage elsewhere covers its native path, for example an app protecting the whole hostname. Clients that send a fixed bearer token, such as the claude.ai custom connector's **API key** option, can't pass Access sign-in.

1. Synchronization stops on a review that names the exact URL and every Access app covering it. The dashboard asks you to confirm that Cloudflare will stop asking for sign-in on that path. The gateway refuses the approval without that confirmation.
2. After approval the plugin creates one self-hosted Access app for that exact path with a reusable **Bypass** policy. Access applies the most specific path, so the broader app keeps protecting every other path. Nothing else changes in the broader app.
3. The gateway still requires a scoped mcpelevator bearer token on the path, whatever auth the server itself uses. Every other path on the reserved hostname stays closed at the origin. Disabling the plugin or making the endpoint Private also closes the path at the origin.

Switching the endpoint to another mode reviews deleting the bypass app, after which Access sign-in applies to the path again. If the bypass app's path or policy is changed in Cloudflare, synchronization blocks until you restore it. An administrator app on the exact native path is never replaced.

## Ownership, recovery and security

- The controller stores selected IDs, generations, private ownership records, backoff and sealed bindings in the gateway data directory. Back up the database and `env.key` together with restricted access. New targets are private. Server IDs survive slug changes. Deleting and recreating a group requires a fresh selection.
- Tunnel adoption pins the account, zone and tunnel. Read–merge–write changes only the selected hostname rule and preserves the catch-all, other hostnames, and origin settings. A conflicting DNS record, earlier wildcard tunnel rule, or multi-destination Access application stops reconciliation. The plugin can adopt a dedicated path-scoped app. Adoption explicitly reviews replacement of the app's policy links. Other applications and unmanaged policy objects remain untouched.
- Cloudflare's tunnel and app update APIs replace whole documents. The worker rereads immediately before those writes. Independently timed writers can still race the provider's PUT. Coordinate edits to the same tunnel or app during updates. Use plugin status and the Cloudflare audit log to resolve conflicts.
- The host checks the package digest, public hostname, exact path, target generation and authentication on each request. It verifies RS256 using the trusted team's keys, application audience, expiry, issued-at, optional not-before, token type and an allowed identity. Edge headers alone grant no access. A group containing the built-in control plane requires a mapped local administrator. Built-in access requires control-plane enforcement and an entitled, active local user for OAuth, or a control credential on the bearer path. Service tokens lack a human control-plane identity. Existing personal-account ownership requirements still apply.
- A removed or renamed public route closes at the origin. Unpublishing closes the route first. Synchronization then shows the ID and destination of each plugin-created Access app proposed for deletion. The app stays in Cloudflare until you approve its current state. If the app changes before approval, review it again. Adopted apps, shared infrastructure and reusable policies are retained. Apps recorded by 0.3.0 or earlier also stay in Cloudflare because those checkpoints could carry a creation flag across adoption. Check the Cloudflare audit log before retiring one manually. Leaving another external hostname pointing to this gateway follows that hostname's existing mcpelevator settings.
- **Retry and diagnostics.** A transient failure produces a bounded retry and closes unverified routes. Correct a permanent conflict and choose **Resynchronize**. For HTTP 403 check token scope, origin Host and allowed identity. For HTTP 401 verify the client URL, app audience, team issuer, local clock and connectivity to the team's JWKS. If OAuth registration fails, compare the client's actual redirect URI. A server's normal 503 can indicate its bridge is still starting. An unexpectedly protected bearer URL usually indicates a broader Access app.
- **Upgrade.** Use **Check for updates → Review update** for a managed install, or atomically replace the JSON on an operator mount. Then review the new digest and grants, and save the retained configuration to authorize the new package version. A readback precedes reopening. To roll back, restore the previous artifact, approve its digest, and verify its checkpoint format is compatible. Keep a data-directory backup for a major-version change. Before downgrading the gateway to a release that predates managed hostnames, disconnect the public ingress.
- **Disable or uninstall.** Disable under Settings → Plugins and remove the JSON from the operator mount. Recovery boot (`MCPE_PLUGIN_RECOVERY=true`) suspends dispatch. An old tunnel route continues to reach a deny-only hostname. Already dispatched operations follow the existing MCP lifecycle. To decommission external resources, first set all targets Private and synchronize, then review retained DNS, tunnel rules, reusable policies and adopted apps in Cloudflare. To erase local secrets and ownership records after disabling, send an authenticated DELETE to `/api/settings/plugins/org.mcpelevator/cloudflare/controller`. The deny-only public hostname reservation survives removal.

## Qualification

`make test` exercises the provider planner against a simulated account. The clean-install test exercises all three account connection methods, including a PKCE code exchange, rotating refresh token, encrypted persistence and replay rejection with an offline token endpoint. It builds the actual JSON with an installed SDK, mounts it on an empty database, approves it through the public admin API, and calls a real supervised stdio MCP server via bearer, user assertion and machine assertion. It exercises group paths, identity rejection, gateway restart state, disable and file removal. The optional browser qualification opens the production dashboard in Chromium and completes the management consent callback against a simulated provider. Provider API traffic and the signing key are fixtures. Browser authorization, real edge propagation and account-specific API behavior require a live Cloudflare test account.

```sh
# Run from the publisher repo, with a compatible gateway source checkout available.
export MCPE_HOST_CHECKOUT=/absolute/path/to/mcpelevator
provider_tests="$PWD/cloudflare/tests"
cd "$MCPE_HOST_CHECKOUT/backend"
uv sync --frozen --extra dev
PYTHONPATH=tests:. uv run pytest -p conftest -q "$provider_tests/qualify_install.py"
```

mcpelevator currently identifies groups by name and has no atomic group-rename operation. A delete followed by creation under a different name appears as a new private group. Select the new group explicitly to publish it.
