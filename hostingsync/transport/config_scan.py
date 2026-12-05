"""Discover and safely update database credentials inside common PHP/web app config files."""
from pathlib import Path
import re
from typing import Optional

_CONFIG_BASENAMES = {"wp-config.php", ".env", "configuration.php", "env.php"}

_WP_DEFINE_RE = re.compile(
    r"""define\s*\(\s*(['"])(?P<key>DB_NAME|DB_USER|DB_PASSWORD|DB_HOST)\1\s*,\s*(?P<q>['"])(?P<val>(?:\\.|(?!\3).)*)\3\s*\)""",
    re.IGNORECASE,
)

_ENV_LINE_RE = re.compile(
    r"""^(?P<prefix>\s*(?:export\s+)?(?P<key>DB_DATABASE|DB_USERNAME|DB_PASSWORD|DB_HOST)\s*=\s*)(?P<q>['"]?)(?P<val>.*?)(?P=q)\s*(?:#.*)?$""",
    re.MULTILINE,
)

_JOOMLA_VAR_RE = re.compile(
    r"""(?P<prefix>(?:public|var)\s+\$(?P<key>db|user|password|host)\s*=\s*)(?P<q>['"])(?P<val>(?:\\.|(?!\3).)*)\3\s*;""",
)

_MAGENTO_KEY_RE = re.compile(
    r"""(?P<prefix>(['"])(?P<key>dbname|username|password|host)\2\s*=>\s*)(?P<q>['"])(?P<val>(?:\\.|(?!\4).)*)\4""",
)


def is_known_config_path(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    if name in _CONFIG_BASENAMES:
        if name == "env.php":
            return rel_path.replace("\\", "/").lower().endswith("app/etc/env.php")
        return True
    return False


def _unescape_php(val: str) -> str:
    return val.replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")


def _escape_php(val: str, quote: str) -> str:
    escaped = val.replace("\\", "\\\\")
    if quote == "'":
        return escaped.replace("'", "\\'")
    return escaped.replace('"', '\\"')


def extract_db_credentials(filename: str, content: str) -> list[dict]:
    """Extract database credentials from a known config file."""
    lower = filename.replace("\\", "/").lower()
    base = Path(lower).name
    found: dict[str, str] = {}

    if base == "wp-config.php":
        for m in _WP_DEFINE_RE.finditer(content):
            k = m.group("key").upper()
            v = _unescape_php(m.group("val"))
            if k == "DB_NAME":
                found["db"] = v
            elif k == "DB_USER":
                found["user"] = v
            elif k == "DB_PASSWORD":
                found["password"] = v
            elif k == "DB_HOST":
                found["host"] = v
        framework = "wordpress"
    elif base == ".env":
        for m in _ENV_LINE_RE.finditer(content):
            k = m.group("key").upper()
            v = m.group("val")
            if k == "DB_DATABASE":
                found["db"] = v
            elif k == "DB_USERNAME":
                found["user"] = v
            elif k == "DB_PASSWORD":
                found["password"] = v
            elif k == "DB_HOST":
                found["host"] = v
        framework = "dotenv"
    elif base == "configuration.php":
        for m in _JOOMLA_VAR_RE.finditer(content):
            k = m.group("key").lower()
            v = _unescape_php(m.group("val"))
            if k == "db":
                found["db"] = v
            elif k == "user":
                found["user"] = v
            elif k == "password":
                found["password"] = v
            elif k == "host":
                found["host"] = v
        framework = "joomla"
    elif lower.endswith("app/etc/env.php") or base == "env.php":
        for m in _MAGENTO_KEY_RE.finditer(content):
            k = m.group("key").lower()
            v = _unescape_php(m.group("val"))
            if k == "dbname":
                found["db"] = v
            elif k == "username":
                found["user"] = v
            elif k == "password":
                found["password"] = v
            elif k == "host":
                found["host"] = v
        framework = "magento"
    else:
        return []

    if not (found.get("db") or found.get("user")):
        return []

    return [
        {
            "framework": framework,
            "file": filename,
            "db": found.get("db", ""),
            "user": found.get("user", ""),
            "password": found.get("password", ""),
            "host": found.get("host", "localhost"),
        }
    ]


def rewrite_config_db_credentials(
    filename: str,
    content: str,
    db_map: dict[str, str],
    user_map: dict[str, str],
    pass_map: dict[str, str],
) -> tuple[str, bool]:
    """Rewrite DB name, username, and password in a config file when mapped values changed."""
    extracted = extract_db_credentials(filename, content)
    if not extracted:
        return content, False

    cur = extracted[0]
    old_db = cur["db"]
    old_user = cur["user"]
    new_db = db_map.get(old_db, old_db)
    new_user = user_map.get(old_user, old_user)
    new_pass: Optional[str] = pass_map.get(new_user) or pass_map.get(old_user)

    if new_db == old_db and new_user == old_user and (new_pass is None or new_pass == cur["password"]):
        return content, False

    lower = filename.replace("\\", "/").lower()
    base = Path(lower).name
    changed = False

    if base == "wp-config.php":
        def repl_wp(m: re.Match) -> str:
            nonlocal changed
            k = m.group("key").upper()
            q = m.group("q")
            if k == "DB_NAME" and new_db != old_db:
                changed = True
                return f"define({m.group(1)}{m.group('key')}{m.group(1)}, {q}{_escape_php(new_db, q)}{q})"
            if k == "DB_USER" and new_user != old_user:
                changed = True
                return f"define({m.group(1)}{m.group('key')}{m.group(1)}, {q}{_escape_php(new_user, q)}{q})"
            if k == "DB_PASSWORD" and new_pass is not None and new_pass != _unescape_php(m.group("val")):
                changed = True
                return f"define({m.group(1)}{m.group('key')}{m.group(1)}, {q}{_escape_php(new_pass, q)}{q})"
            return m.group(0)

        new_content = _WP_DEFINE_RE.sub(repl_wp, content)
        return new_content, changed

    if base == ".env":
        def repl_env(m: re.Match) -> str:
            nonlocal changed
            k = m.group("key").upper()
            q = m.group("q") or ('"' if k == "DB_PASSWORD" and new_pass and any(c.isspace() or c == "#" for c in new_pass) else "")
            if k == "DB_DATABASE" and new_db != old_db:
                changed = True
                return f"{m.group('prefix')}{q}{new_db}{q}"
            if k == "DB_USERNAME" and new_user != old_user:
                changed = True
                return f"{m.group('prefix')}{q}{new_user}{q}"
            if k == "DB_PASSWORD" and new_pass is not None and new_pass != m.group("val"):
                changed = True
                return f"{m.group('prefix')}{q}{new_pass}{q}"
            return m.group(0)

        new_content = _ENV_LINE_RE.sub(repl_env, content)
        return new_content, changed

    if base == "configuration.php":
        def repl_joomla(m: re.Match) -> str:
            nonlocal changed
            k = m.group("key").lower()
            q = m.group("q")
            if k == "db" and new_db != old_db:
                changed = True
                return f"{m.group('prefix')}{q}{_escape_php(new_db, q)}{q};"
            if k == "user" and new_user != old_user:
                changed = True
                return f"{m.group('prefix')}{q}{_escape_php(new_user, q)}{q};"
            if k == "password" and new_pass is not None and new_pass != _unescape_php(m.group("val")):
                changed = True
                return f"{m.group('prefix')}{q}{_escape_php(new_pass, q)}{q};"
            return m.group(0)

        new_content = _JOOMLA_VAR_RE.sub(repl_joomla, content)
        return new_content, changed

    if lower.endswith("app/etc/env.php") or base == "env.php":
        def repl_mag(m: re.Match) -> str:
            nonlocal changed
            k = m.group("key").lower()
            q = m.group("q")
            if k == "dbname" and new_db != old_db:
                changed = True
                return f"{m.group('prefix')}{q}{_escape_php(new_db, q)}{q}"
            if k == "username" and new_user != old_user:
                changed = True
                return f"{m.group('prefix')}{q}{_escape_php(new_user, q)}{q}"
            if k == "password" and new_pass is not None and new_pass != _unescape_php(m.group("val")):
                changed = True
                return f"{m.group('prefix')}{q}{_escape_php(new_pass, q)}{q}"
            return m.group(0)

        new_content = _MAGENTO_KEY_RE.sub(repl_mag, content)
        return new_content, changed

    return content, False
