"""Optional SSH probe helper using asyncssh."""
from hostingsync.core.crypto import redact_secrets
from hostingsync.core.models import SshConfig

_PROBE_CMD = (
    "id -u; "
    "for b in tar rsync mysqldump mysql sha256sum plesk whmapi1; do "
    "command -v $b >/dev/null 2>&1 && echo $b; "
    "done"
)


async def probe_ssh(ssh: SshConfig, fallback_host: str, timeout: float = 10.0) -> dict:
    """Run a strictly read-only SSH capability check."""
    host = ssh.host.strip() or fallback_host.strip()
    username = ssh.username.strip() or "root"
    secrets = [ssh.password, ssh.private_key]

    connect_kwargs: dict = {
        "host": host,
        "port": int(ssh.port or 22),
        "username": username,
        "known_hosts": None,
        "connect_timeout": timeout,
        # Use AsyncSSH defaults even if local SSH config enables legacy DSA.
        "server_host_key_algs": "default",
        "signature_algs": "default",
    }

    try:
        import asyncssh

        if ssh.auth_type == "key":
            if not ssh.private_key.strip():
                return {
                    "reachable": False,
                    "is_root": False,
                    "tools": [],
                    "error": "SSH private key is empty.",
                }
            key = asyncssh.import_private_key(ssh.private_key.strip())
            if key.get_algorithm() == "ssh-dss":
                return {
                    "reachable": False,
                    "is_root": False,
                    "tools": [],
                    "error": "DSA SSH keys are unsupported. Use an Ed25519 key.",
                }
            connect_kwargs["client_keys"] = [key]
        else:
            connect_kwargs["password"] = ssh.password

        async with asyncssh.connect(**connect_kwargs) as conn:
            result = await conn.run(_PROBE_CMD, check=False, timeout=timeout)
            lines = [ln.strip() for ln in (result.stdout or "").splitlines() if ln.strip()]
            is_root = bool(lines and lines[0] == "0")
            tools = [ln for ln in lines[1:] if ln.isalnum()]
            return {
                "reachable": True,
                "is_root": is_root,
                "tools": tools,
                "error": None,
            }
    except Exception as exc:
        return {
            "reachable": False,
            "is_root": False,
            "tools": [],
            "error": redact_secrets(str(exc), secrets),
        }
