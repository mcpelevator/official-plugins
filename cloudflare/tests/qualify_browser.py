"""Exercise the shipped dashboard against the installed package and a simulated OAuth provider."""

import json
import os
import shutil
import socket
import threading
import time
from html import escape
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import uvicorn
import pytest
from app.config import get_settings
from app.main import create_app
from app.plugins import controller_oauth
from playwright.sync_api import sync_playwright
from fake_cloud import ACCOUNT, ZONE, FakeCloud
from qualify_install import fixture_worker, pack_for_host


RELAY = Path(os.environ["MCPE_HOST_CHECKOUT"]) / "site/connect/cloudflare"


@pytest.mark.parametrize("built_in", [True, False])
def test_dashboard_account_consent(tmp_path, monkeypatch, built_in):
    settings = get_settings()
    monkeypatch.setattr("app.db._engine", None)
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "frontend_dir", Path(os.environ["MCPE_HOST_CHECKOUT"]) / "frontend/build")
    folder = tmp_path / "plugins/org.mcpelevator"
    folder.mkdir(parents=True)
    bundle = pack_for_host(tmp_path)
    (folder / "cloudflare.json").write_bytes(bundle)
    profile = json.loads(bundle)["contributes"][0]["oauth"]
    client_profile = profile.get("client")
    if built_in and not client_profile:
        pytest.skip("The package ships no OAuth client yet")

    def exchange(req):
        assert str(req.url) == profile["token"]
        fields = parse_qs(req.content.decode())
        assert fields["code"] == ["browser-code"] and fields["client_id"] == [client_profile["id"] if built_in else "browser-client"]
        assert "code_verifier" in fields
        assert fields["redirect_uri"] == [client_profile["redirect"] if built_in else origin + "/settings/plugin-oauth"]
        return httpx.Response(200, json={"token_type": "Bearer", "access_token": "installer-fixture",
                                        "refresh_token": "test-refresh", "expires_in": 3600})

    mock = httpx.MockTransport(exchange)
    monkeypatch.setattr(controller_oauth, "httpx", SimpleNamespace(
        AsyncClient=lambda **kwargs: httpx.AsyncClient(transport=mock, **kwargs)))
    server = uvicorn.Server(uvicorn.Config(create_app(), log_level="warning", access_log=False))
    cloud = FakeCloud()
    provider = fixture_worker(tmp_path, monkeypatch, cloud)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 30
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert server.started
            api = "/api/settings/plugins"
            control = api + "/org.mcpelevator/cloudflare"
            with httpx.Client(base_url=origin, trust_env=False) as client:
                item, = client.get(api).raise_for_status().json()
                client.put(control + "/approval",
                           json={k: item[k] for k in ("digest", "grants")}).raise_for_status()
                with sync_playwright() as pw:
                    browser = pw.chromium.launch(executable_path=shutil.which("google-chrome") or None)
                    page = browser.new_page()

                    def consent(route):
                        query = parse_qs(urlsplit(route.request.url).query)
                        assert query["response_mode"] == ["fragment"] and query["code_challenge_method"] == ["S256"]
                        assert query["redirect_uri"] == [
                            client_profile["redirect"] if built_in else origin + "/settings/plugin-oauth"]
                        fragment = urlencode({"state": query["state"][0], "code": "browser-code", "iss": profile["issuer"]})
                        callback = escape(query["redirect_uri"][0] + "#" + fragment, quote=True)
                        route.fulfill(content_type="text/html", body=f'<a href="{callback}">Approve test account</a>')

                    page.route(profile["authorize"] + "**", consent)
                    # The published page itself, straight from the gateway checkout.
                    if client_profile:
                        page.route(client_profile["redirect"] + "**", lambda route: route.fulfill(
                            path=RELAY / (urlsplit(route.request.url).path.rpartition("/")[2] or "index.html")))
                    page.goto(origin + "/settings?tab=plugins")
                    page.get_by_role("button", name="Manage integration").click()
                    if built_in:
                        page.get_by_role("button", name="Connect with Cloudflare").click()
                    else:
                        page.get_by_text("Other ways to connect" if client_profile else "Or sign in with an OAuth client").click()
                        page.get_by_label("OAuth client ID").fill("browser-client")
                        page.get_by_role("button", name="Connect with your client" if client_profile else "Connect with Cloudflare").click()
                    page.get_by_text("Approve test account").click()
                    if built_in:
                        page.get_by_text(origin, exact=True).wait_for()
                        assert not urlsplit(page.url).fragment
                        page.get_by_role("button", name="Continue to this gateway").click()
                    page.get_by_text("Connected", exact=True).wait_for()
                    page.get_by_role("combobox", name="Cloudflare account").select_option(ACCOUNT)
                    page.get_by_role("combobox", name="DNS zone").select_option(ZONE)
                    page.get_by_role("combobox", name="Remotely managed tunnel").wait_for()
                    assert not cloud.writes
                    assert not urlsplit(page.url).fragment
                    assert parse_qs(urlsplit(page.url).query)["integration"] == ["org.mcpelevator/cloudflare"]
                    assert client.get(control + "/controller").json()["oauthConnected"]
                    browser.close()
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            provider.shutdown()
            provider.server_close()
