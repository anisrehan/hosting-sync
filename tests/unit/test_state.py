import sqlite3
from hostingsync.core.models import Capabilities, ServerAuth, SshConfig
from hostingsync.core.state import StateStore


def test_users_and_settings(tmp_path):
    store = StateStore(db_path=tmp_path / "state.db")
    assert store.has_users() is False
    assert store.get_password_fallback_policy() == "pause_and_ask"

    uid = store.create_user("admin", "StrongPass123")
    assert uid >= 1
    assert store.has_users() is True
    assert store.authenticate_user("admin", "StrongPass123") == {"id": uid, "username": "admin"}
    assert store.authenticate_user("admin", "bad") is None

    store.update_user_password(uid, "NewPass456")
    assert store.authenticate_user("admin", "NewPass456") is not None

    store.set_setting("password_fallback_policy", "auto_generate")
    assert store.get_password_fallback_policy() == "auto_generate"


def test_server_crud_encrypts_secrets_and_preserves_blank_updates(tmp_path):
    db_file = tmp_path / "state.db"
    store = StateStore(db_path=db_file)

    auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="login",
        username="root",
        password="PlainWhmPassword!",
        ssh=SshConfig(
            enabled=True,
            host="s75b.example.com",
            port=22,
            username="root",
            auth_type="password",
            password="PlainSshPassword!",
        ),
    )
    sid = store.create_server("Target cPanel", auth)
    loaded = store.get_server(sid)
    assert loaded is not None
    assert loaded.auth.password == "PlainWhmPassword!"
    assert loaded.auth.ssh.password == "PlainSshPassword!"

    # Verify raw SQLite columns never store plaintext secrets
    raw_conn = sqlite3.connect(str(db_file))
    row = raw_conn.execute(
        "SELECT password_enc, ssh_password_enc FROM servers WHERE id = ?", (sid,)
    ).fetchone()
    raw_conn.close()
    assert "PlainWhmPassword!" not in row[0]
    assert "PlainSshPassword!" not in row[1]

    # Updating with blank passwords keeps stored secrets intact
    updated_auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="login",
        username="root",
        password="",
        ssh=SshConfig(enabled=True, host="s75b.example.com", port=22, username="root", password=""),
    )
    assert store.update_server(sid, "Renamed cPanel", updated_auth) is True
    reloaded = store.get_server(sid)
    assert reloaded is not None
    assert reloaded.name == "Renamed cPanel"
    assert reloaded.auth.password == "PlainWhmPassword!"
    assert reloaded.auth.ssh.password == "PlainSshPassword!"

    # Save capabilities
    caps = Capabilities(panel_reachable=True, panel_version="11.120", tier="api_only")
    store.save_server_capabilities(sid, caps)
    with_caps = store.get_server(sid)
    assert with_caps is not None
    assert with_caps.last_capabilities is not None
    assert with_caps.last_capabilities.tier == "api_only"

    store.delete_server(sid)
    assert store.get_server(sid) is None
