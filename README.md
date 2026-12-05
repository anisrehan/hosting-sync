# hosting-sync

An open-source, self-hosted Python web application for migrating hosting accounts between control panels — starting with **cPanel/WHM ⇄ Plesk** (bidirectional and same-panel) via pluggable adapters.

## Hybrid Access Model

Each server profile accepts whatever level of access you have:

- **Panel Login (username + password)** — automatically resolves WHM `cpsess` sessions (port `2087`) or Plesk REST API v2 Basic Auth (port `8443`).
- **Panel API Token / Key** — stateless WHM API Tokens or Plesk API Keys.
- **Optional SSH (password or key)** — upgrades that server to **Hybrid SSH** tier for faster transfers, native checksums, exact DB/mailbox hash cloning, and Maildir sync.

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

### 1. Read-Only Capability Probe (CLI)

Test connectivity and see exact panel/SSH capabilities without making any changes:

```bash
# cPanel / WHM (username + password)
.venv/bin/hosting-sync probe --panel cpanel --host s75b.example.com --user root

# Plesk (username + password or API key)
.venv/bin/hosting-sync probe --panel plesk --host s7.example.com --user admin

# Include optional SSH check and JSON output
.venv/bin/hosting-sync probe --panel plesk --host s7.example.com --user admin --ssh-user root --json
```

### 2. Launch the Web UI

```bash
.venv/bin/hosting-sync serve --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` in your browser. On first run you will be prompted to create an admin login (or set `HOSTING_SYNC_ADMIN_USER` and `HOSTING_SYNC_ADMIN_PASS` environment variables).

## Security

- All stored server passwords, API tokens, and SSH private keys are encrypted at rest with Fernet (`~/.config/hosting-sync/secret.key`, mode `0600`).
- Override data directory with `HOSTING_SYNC_DATA_DIR`.
- Admin passwords are hashed with `scrypt`; sessions use signed `HttpOnly` cookies with CSRF validation.
- Binds to `127.0.0.1` by default. Put behind an HTTPS reverse proxy (Nginx/Caddy) if exposing remotely.

## Development & Tests

```bash
.venv/bin/pytest -v
```

## Roadmap

- **Phase 0 & 1:** Capability probe CLI, hybrid cPanel/WHM & Plesk read adapters, encrypted SQLite state, admin auth, self-contained Web UI (server profiles, live capability probe, searchable/sortable account browser, tabbed account inspector), and ported hardened IMAP sync engine.
- **Phase 2:** Dry-run migration planner + idempotent account, domain, database & user provisioning.
- **Phase 3–4:** Hybrid file transfer (FTPS relay / Fileman / SSH) & database transfer (PHP helper / `mysqldump` + config-file password discovery).
- **Phase 5:** Mailbox creation + IMAP / Maildir sync integration.
- **Phase 6:** Unified verification reports + interactive DNS cutover & propagation checker + final delta sync.
