"""Discover and safely update database credentials inside common PHP/web app config files."""
from pathlib import Path
import re
from typing import Optional

_CONFIG_BASENAMES = {"wp-config.php", "config.php", ".env", "configuration.php", "env.php"}

_DB_DEFINE_RE = re.compile(
    r"""define\s*\(\s*(['"])(?P<key>DB_NAME|DB_USER|DB_DATABASE|DB_USERNAME|DB_PASSWORD|DB_HOST|DB_HOSTNAME)\1\s*,\s*(?P<q>['"])(?P<val>(?:\\.|(?!\3).)*)\3\s*\)""",
    re.IGNORECASE,
)

_PHP_CONFIG_KEYS = {
    "wp-config.php": ("wordpress", {"DB_NAME": "db", "DB_USER": "user", "DB_PASSWORD": "password", "DB_HOST": "host"}),
    "config.php": ("opencart", {"DB_DATABASE": "db", "DB_USERNAME": "user", "DB_PASSWORD": "password", "DB_HOSTNAME": "host"}),
}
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

    if base in _PHP_CONFIG_KEYS:
        framework, keys = _PHP_CONFIG_KEYS[base]
        for m in _DB_DEFINE_RE.finditer(content):
            key = keys.get(m.group("key").upper())
            if key:
                found[key] = _unescape_php(m.group("val"))
        if base == "config.php" and not (found.get("db") and found.get("user")):
            return []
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

    if base in _PHP_CONFIG_KEYS:
        _, keys = _PHP_CONFIG_KEYS[base]

        def repl_define(m: re.Match) -> str:
            nonlocal changed
            key = keys.get(m.group("key").upper())
            q = m.group("q")
            value = {"db": new_db, "user": new_user, "password": new_pass}.get(key)
            if value is None or value == _unescape_php(m.group("val")):
                return m.group(0)
            changed = True
            start = m.start("val") - m.start()
            end = m.end("val") - m.start()
            original = m.group(0)
            return original[:start] + _escape_php(value, q) + original[end:]

        new_content = _DB_DEFINE_RE.sub(repl_define, content)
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
