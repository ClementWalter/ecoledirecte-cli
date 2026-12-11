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
"""Without a Keychain no save path writes the password, to the working copy or the broker. No network."""

import json
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent.parent))
import ecoledirecte_cli as ed  # noqa: E402

SECRET = "synthetic-secret-password"
ACCOUNT = {"prenom": "Ada", "nom": "Lovelace", "typeCompte": "1", "main": True}
SESSION = {"identifiant": "parent", "fa": [{"cn": "cn", "cv": "cv"}], "token": "t1", "twofaToken": "2fa", "accounts": [ACCOUNT]}


@pytest.fixture
def home(monkeypatch, tmp_path):
    """A config directory in tmp_path on a machine without a Keychain."""
    monkeypatch.setattr(ed, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(ed, "CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr(ed, "keychain_available", lambda: False)
    return tmp_path


@pytest.fixture
def broker(monkeypatch):
    """Payloads handed to the broker stub's `save`; its `load` finds nothing."""
    saved: list[dict] = []

    def stub(action, payload=None):
        if action == "save":
            saved.append(payload)
            return {"configured": True, "pending": False}
        return None

    monkeypatch.setattr(ed, "_auth_broker", stub)
    return saved


@pytest.fixture
def logged_in(monkeypatch):
    """`authenticate` stubbed to succeed, returning the password as the real one does."""
    monkeypatch.setattr(ed, "authenticate", lambda identifiant, password, fa, choose=None: {**SESSION, "password": password})


def on_disk(home: Path) -> str:
    return (home / "config.json").read_text()


def test_save_config_keeps_password_out_of_the_file(home, broker):
    ed.save_config({**SESSION, "password": SECRET})
    assert SECRET not in on_disk(home)


def test_save_config_keeps_password_out_of_the_broker(home, broker):
    ed.save_config({**SESSION, "password": SECRET})
    assert SECRET not in json.dumps(broker)


def test_save_config_keeps_session_material(home, broker):
    ed.save_config({**SESSION, "password": SECRET})
    assert json.loads(on_disk(home)) == SESSION


def test_keychain_machine_keeps_password_out_of_the_file(home, broker, monkeypatch):
    monkeypatch.setattr(ed, "keychain_available", lambda: True)
    ed.save_config({**SESSION, "password": SECRET})
    assert SECRET not in on_disk(home)


def test_keychain_machine_still_syncs_password_to_the_broker(home, broker, monkeypatch):
    monkeypatch.setattr(ed, "keychain_available", lambda: True)
    ed.save_config({**SESSION, "password": SECRET})
    assert broker[0]["password"] == SECRET


def test_login_writes_no_password_file(home, broker, logged_in):
    CliRunner().invoke(ed.cli, ["login", "-u", "parent"], env={"ECOLEDIRECTE_PASSWORD": SECRET})
    assert SECRET not in on_disk(home)


def test_login_sends_no_password_to_the_broker(home, broker, logged_in):
    CliRunner().invoke(ed.cli, ["login", "-u", "parent"], env={"ECOLEDIRECTE_PASSWORD": SECRET})
    assert SECRET not in json.dumps(broker)


def test_login_says_to_relink_publicly_on_expiry(home, broker, logged_in):
    result = CliRunner().invoke(ed.cli, ["login", "-u", "parent"], env={"ECOLEDIRECTE_PASSWORD": SECRET})
    assert "link --public" in result.output


def test_link_login_writes_no_password_file(home, broker):
    ed._save_login({**SESSION, "password": SECRET})
    assert SECRET not in on_disk(home)


def test_link_login_sends_no_password_to_the_broker(home, broker):
    ed._save_login({**SESSION, "password": SECRET})
    assert SECRET not in json.dumps(broker)


def test_reauth_writes_no_password_file(home, broker, logged_in):
    ed.EDClient({**SESSION, "password": SECRET}, session=object())._reauth()
    assert SECRET not in on_disk(home)


def test_reauth_sends_no_password_to_the_broker(home, broker, logged_in):
    ed.EDClient({**SESSION, "password": SECRET}, session=object())._reauth()
    assert SECRET not in json.dumps(broker)


def test_require_login_scrubs_an_older_plaintext_file(home, broker):
    (home / "config.json").write_text(json.dumps({**SESSION, "password": SECRET}))
    ed.require_login()
    assert SECRET not in on_disk(home)


def test_require_login_sends_no_password_to_the_broker(home, broker):
    (home / "config.json").write_text(json.dumps({**SESSION, "password": SECRET}))
    ed.require_login()
    assert SECRET not in json.dumps(broker)


def test_require_login_keeps_a_vault_password_in_memory(home, monkeypatch):
    monkeypatch.setattr(ed, "_auth_broker", lambda action, payload=None: {**SESSION, "password": SECRET})
    assert ed.require_login()["password"] == SECRET


def test_auth_sync_of_an_older_plaintext_file_sends_no_password(home, broker):
    (home / "config.json").write_text(json.dumps({**SESSION, "password": SECRET}))
    (home / "config.auth-pending").touch()
    CliRunner().invoke(ed.cli, ["auth-sync"])
    assert SECRET not in json.dumps(broker)


def test_expired_session_without_password_points_to_link_public(home, broker, monkeypatch):
    client = ed.EDClient(dict(SESSION), session=object())

    def expired(*args):
        raise ed.EDError("Token invalide !", code=ed.CODE_EXPIRED_TOKEN)

    monkeypatch.setattr(client, "_post_once", expired)
    with pytest.raises(ed.EDError, match="ecoledirecte link --public"):
        client.post("familles/1/messages.awp")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
