#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "pytest==9.1.1",
#     "click==8.4.2",
#     "curl_cffi==0.15.0",
#     "rich==15.0.0",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-13T00:00:00Z"
# ///
"""`link --public`: the tokenized page server, the cloudflared download and tunnel, and the blocking flow.

Offline: cloudflared is a stub script and the tunnel a stub class; the page server is real on 127.0.0.1.
"""

import hashlib
import io
import json
import sys
import tarfile
import textwrap
import threading
import urllib.error
import urllib.request
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent.parent))
import ecoledirecte_cli as ed  # noqa: E402

STUB_URL = "https://stub-words-here.trycloudflare.com"
ACCOUNT = {"prenom": "Ada", "nom": "Lovelace", "typeCompte": "1", "main": True}


def get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def post(url: str, body: dict) -> int:
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


@pytest.fixture
def page():
    """A real page server for a fresh flow; its base URL, tokenized path and flow."""
    flow = ed.LinkFlow("parent", None, timeout=1)
    server, path = ed.serve_link_page(flow)
    yield f"http://127.0.0.1:{server.server_port}", path, flow
    server.shutdown()


# ---- the tokenized page ------------------------------------------------------


def test_page_answers_on_its_token_path(page):
    base, path, _ = page
    assert get(base + path)[0] == 200


def test_page_fits_a_phone_screen(page):
    base, path, _ = page
    assert 'name=viewport content="width=device-width' in get(base + path)[1]


def test_root_is_not_found(page):
    base, _, _ = page
    assert get(base + "/")[0] == 404


def test_wrong_token_is_not_found(page):
    base, _, _ = page
    assert get(base + "/not-the-token/")[0] == 404


def test_state_under_a_wrong_token_is_not_found(page):
    base, _, _ = page
    assert get(base + "/not-the-token/state")[0] == 404


def test_credentials_under_a_wrong_token_are_refused(page):
    base, _, _ = page
    assert post(base + "/not-the-token/credentials", {"identifiant": "x", "password": "y"}) == 404


def test_credentials_under_a_wrong_token_never_reach_the_flow(page):
    base, _, flow = page
    post(base + "/not-the-token/credentials", {"identifiant": "x", "password": "y"})
    assert flow.credentials.empty()


def test_credentials_on_the_token_path_reach_the_flow(page):
    base, path, flow = page
    post(base + path + "credentials", {"identifiant": "parent", "password": "pw"})
    assert flow.credentials.get(timeout=1) == ("parent", "pw")


# ---- cloudflared -------------------------------------------------------------


def test_linux_amd64_asset():
    assert ed.cloudflared_asset("linux", "x86_64")[0] == "cloudflared-linux-amd64"


def test_linux_arm64_asset():
    assert ed.cloudflared_asset("linux", "aarch64")[0] == "cloudflared-linux-arm64"


def test_apple_silicon_asset_is_a_tarball():
    assert ed.cloudflared_asset("darwin", "arm64")[0] == "cloudflared-darwin-arm64.tgz"


def test_unsupported_platform_names_the_fix():
    with pytest.raises(click.ClickException, match="install cloudflared on PATH"):
        ed.cloudflared_asset("win32", "AMD64")


@pytest.fixture
def linux_amd64(monkeypatch):
    """This machine seen as linux/amd64, whose pinned asset is the bytes returned."""
    blob = b"#!/bin/sh\necho cloudflared stub\n"
    monkeypatch.setattr(ed.sys, "platform", "linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    monkeypatch.setitem(ed.CLOUDFLARED_ASSETS, ("linux", "amd64"), ("cloudflared-linux-amd64", hashlib.sha256(blob).hexdigest()))
    return blob


def test_download_installs_the_checked_binary(linux_amd64, tmp_path):
    ed.download_cloudflared(tmp_path / "cloudflared", fetch=lambda url: linux_amd64)
    assert (tmp_path / "cloudflared").read_bytes() == linux_amd64


def test_download_makes_the_binary_executable(linux_amd64, tmp_path):
    ed.download_cloudflared(tmp_path / "cloudflared", fetch=lambda url: linux_amd64)
    assert (tmp_path / "cloudflared").stat().st_mode & 0o111 == 0o111


def test_download_fetches_the_pinned_release(linux_amd64, tmp_path):
    urls = []
    ed.download_cloudflared(tmp_path / "cloudflared", fetch=lambda url: urls.append(url) or linux_amd64)
    assert urls == [f"https://github.com/cloudflare/cloudflared/releases/download/{ed.CLOUDFLARED_VERSION}/cloudflared-linux-amd64"]


def test_download_refuses_a_hash_mismatch(linux_amd64, tmp_path):
    with pytest.raises(click.ClickException, match="does not match its pinned SHA-256"):
        ed.download_cloudflared(tmp_path / "cloudflared", fetch=lambda url: b"tampered")


def test_download_installs_nothing_on_a_hash_mismatch(linux_amd64, tmp_path):
    with pytest.raises(click.ClickException):
        ed.download_cloudflared(tmp_path / "cloudflared", fetch=lambda url: b"tampered")
    assert not (tmp_path / "cloudflared").exists()


def test_tarball_yields_its_cloudflared_member():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("cloudflared")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"exe!"))
    assert ed._cloudflared_from_release(buffer.getvalue(), "cloudflared-darwin-arm64.tgz") == b"exe!"


def stub_cloudflared(tmp_path: Path, body: str) -> str:
    """An executable standing in for cloudflared, running `body` as Python."""
    script = tmp_path / "cloudflared"
    script.write_text(f"#!{sys.executable}\nimport sys, time\n" + textwrap.dedent(body))
    script.chmod(0o755)
    return str(script)


TUNNEL_LOG = f"""
sys.stderr.write("INF Requesting new quick Tunnel on trycloudflare.com...\\n")
sys.stderr.write("INF |  {STUB_URL}  |\\n")
sys.stderr.write("INF Registered tunnel connection connIndex=0\\n")
sys.stderr.flush()
time.sleep(60)
"""


def test_tunnel_returns_the_trycloudflare_url(tmp_path):
    tunnel = ed.QuickTunnel(1, binary=stub_cloudflared(tmp_path, TUNNEL_LOG))
    try:
        assert tunnel.start(timeout=10) == STUB_URL
    finally:
        tunnel.close()


def test_closing_the_tunnel_stops_cloudflared(tmp_path):
    tunnel = ed.QuickTunnel(1, binary=stub_cloudflared(tmp_path, TUNNEL_LOG))
    tunnel.start(timeout=10)
    tunnel.close()
    assert tunnel.proc.poll() is not None


def test_tunnel_that_dies_early_names_the_fix(tmp_path):
    tunnel = ed.QuickTunnel(1, binary=stub_cloudflared(tmp_path, 'sys.stderr.write("ERR failed to request quick Tunnel\\n")\n'))
    with pytest.raises(click.ClickException, match="run `link --public` again"):
        tunnel.start(timeout=10)


# ---- the blocking command ----------------------------------------------------


class StubTunnel:
    """QuickTunnel without cloudflared: `start` returns STUB_URL and runs `on_start` against the local page."""

    instances: list["StubTunnel"] = []
    on_start = None

    def __init__(self, port: int, binary: str | None = None):
        self.port = port
        self.closed = False
        StubTunnel.instances.append(self)

    def start(self, timeout: float = 0) -> str:
        if StubTunnel.on_start:
            StubTunnel.on_start(self)
        return STUB_URL

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def public(monkeypatch, tmp_path):
    """`link --public` with the stub tunnel, no Keychain, no broker and a config in tmp_path."""
    StubTunnel.instances = []
    StubTunnel.on_start = None
    monkeypatch.setattr(ed, "QuickTunnel", StubTunnel)
    monkeypatch.setattr(ed, "wait_reachable", lambda url: True)
    monkeypatch.setattr(ed, "LINK_GRACE", 0)
    monkeypatch.setattr(ed, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(ed, "CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr(ed, "keychain_available", lambda: False)
    monkeypatch.setattr(ed, "_auth_broker", lambda action, payload=None: None)
    return tmp_path


def run_public(*extra: str):
    return CliRunner().invoke(ed.cli, ["link", "--public", "--json", *extra])


def lines(result) -> list[dict]:
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def test_public_link_prints_the_tunnel_url_with_the_token_path(public):
    first = lines(run_public("--timeout", "0.2"))[0]
    assert first["url"].startswith(STUB_URL + "/") and first["url"].endswith("/") and len(first["url"]) > len(STUB_URL) + 10


def test_public_link_times_out_with_exit_4(public):
    assert run_public("--timeout", "0.2").exit_code == 4


def test_public_link_reports_the_timeout_as_json(public):
    assert lines(run_public("--timeout", "0.2"))[-1]["status"] == "timeout"


def test_public_link_closes_the_tunnel_on_timeout(public):
    run_public("--timeout", "0.2")
    assert StubTunnel.instances[0].closed


def test_public_link_timeout_without_json_names_the_fix(public):
    result = CliRunner().invoke(ed.cli, ["link", "--public", "--timeout", "0.2"])
    assert "Run `ecoledirecte link --public` again" in result.output


def test_public_link_ctrl_c_exits_130(public):
    def interrupt(tunnel):
        raise KeyboardInterrupt

    StubTunnel.on_start = interrupt
    assert run_public().exit_code == 130


def test_public_link_ctrl_c_closes_the_tunnel(public):
    def interrupt(tunnel):
        raise KeyboardInterrupt

    StubTunnel.on_start = interrupt
    run_public()
    assert StubTunnel.instances[0].closed


@pytest.fixture
def signs_in(public, monkeypatch):
    """Someone signs in through the real page as soon as the tunnel is up."""
    monkeypatch.setattr(ed, "authenticate", lambda identifiant, password, fa, choose=None: {
        "identifiant": identifiant, "password": password, "fa": [], "token": "t", "twofaToken": "2fa", "accounts": [ACCOUNT],
    })
    served = {}
    real_serve = ed.serve_link_page

    def serve(flow):
        server, path = real_serve(flow)
        served["path"] = path
        return server, path

    monkeypatch.setattr(ed, "serve_link_page", serve)

    def sign_in(tunnel):
        url = f"http://127.0.0.1:{tunnel.port}{served['path']}credentials"
        threading.Timer(0.1, post, (url, {"identifiant": "parent", "password": "synthetic-secret"})).start()

    StubTunnel.on_start = sign_in
    return public


def test_public_link_exits_0_once_signed_in(signs_in):
    assert run_public("--timeout", "5").exit_code == 0


def test_public_link_reports_the_account(signs_in):
    assert lines(run_public("--timeout", "5"))[-1] == {"status": "connected", "name": "Ada Lovelace", "etablissement": None}


def test_public_link_closes_the_tunnel_once_signed_in(signs_in):
    run_public("--timeout", "5")
    assert StubTunnel.instances[0].closed


def test_public_link_saves_no_password(signs_in):
    run_public("--timeout", "5")
    assert "synthetic-secret" not in (signs_in / "config.json").read_text()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
