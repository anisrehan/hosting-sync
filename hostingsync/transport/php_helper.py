"""One-shot token-protected PHP helper for API-only DB dump/import and target verification."""
import gzip
import secrets
import time
from typing import Optional
import httpx

from hostingsync.core.models import FtpCredentials
from hostingsync.transport.ftp_relay import FtpClient

_PHP_HELPER_TEMPLATE = r'''<?php
define('HS_TOKEN', '__TOKEN__');
define('HS_EXPIRES', __EXPIRES__);
@set_time_limit(300);
@ini_set('memory_limit', '512M');

if (time() > HS_EXPIRES) {
    @unlink(__FILE__);
    http_response_code(410);
    header('Content-Type: application/json');
    echo json_encode(['ok' => false, 'error' => 'Helper expired']);
    exit;
}

$hdr = isset($_SERVER['HTTP_X_HS_TOKEN']) ? $_SERVER['HTTP_X_HS_TOKEN'] : '';
if (!hash_equals(HS_TOKEN, $hdr)) {
    http_response_code(403);
    header('Content-Type: application/json');
    echo json_encode(['ok' => false, 'error' => 'Forbidden']);
    exit;
}

$action = isset($_GET['action']) ? $_GET['action'] : (isset($_POST['action']) ? $_POST['action'] : 'ping');

if ($action === 'cleanup') {
    @unlink(__FILE__);
    header('Content-Type: application/json');
    echo json_encode(['ok' => true]);
    exit;
}

if ($action === 'ping') {
    header('Content-Type: application/json');
    echo json_encode([
        'ok' => true,
        'php' => PHP_VERSION,
        'has_mysqli' => class_exists('mysqli'),
        'has_zlib' => function_exists('gzencode'),
    ]);
    exit;
}

if ($action === 'verify_files') {
    header('Content-Type: application/json');
    $raw = file_get_contents('php://input');
    $payload = json_decode($raw, true);
    $paths = isset($payload['paths']) && is_array($payload['paths']) ? $payload['paths'] : [];
    $base = realpath(__DIR__);
    $hashes = [];
    foreach ($paths as $rel) {
        $rel = ltrim(str_replace('\\', '/', (string)$rel), '/');
        if (strpos($rel, '..') !== false) continue;
        $full = $base . DIRECTORY_SEPARATOR . $rel;
        if (is_file($full)) {
            $hashes[$rel] = [
                'size' => filesize($full),
                'sha256' => hash_file('sha256', $full),
            ];
        }
    }
    echo json_encode(['ok' => true, 'hashes' => $hashes]);
    exit;
}

function hs_db_connect() {
    $host = isset($_POST['host']) && $_POST['host'] !== '' ? $_POST['host'] : 'localhost';
    $user = isset($_POST['user']) ? $_POST['user'] : '';
    $pass = isset($_POST['pass']) ? $_POST['pass'] : '';
    $db   = isset($_POST['db'])   ? $_POST['db']   : '';
    $mysqli = @new mysqli($host, $user, $pass, $db);
    if ($mysqli->connect_errno) {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => $mysqli->connect_error]);
        exit;
    }
    $mysqli->set_charset('utf8mb4');
    return $mysqli;
}

if ($action === 'verify_db') {
    $mysqli = hs_db_connect();
    $tables = [];
    $res = $mysqli->query('SHOW FULL TABLES WHERE Table_type = "BASE TABLE"');
    if ($res) {
        while ($row = $res->fetch_row()) {
            $tbl = $row[0];
            $esc = '`' . str_replace('`', '``', $tbl) . '`';
            $cnt_r = $mysqli->query("SELECT COUNT(*) FROM $esc");
            $cnt = $cnt_r ? (int)$cnt_r->fetch_row()[0] : 0;
            $chk_r = $mysqli->query("CHECKSUM TABLE $esc");
            $chk = '';
            if ($chk_r && ($cr = $chk_r->fetch_assoc())) {
                $chk = isset($cr['Checksum']) ? (string)$cr['Checksum'] : '';
            }
            $tables[$tbl] = ['rows' => $cnt, 'checksum' => $chk];
        }
    }
    header('Content-Type: application/json');
    echo json_encode(['ok' => true, 'tables' => $tables]);
    exit;
}

if ($action === 'dump') {
    $mysqli = hs_db_connect();
    $sql = "SET FOREIGN_KEY_CHECKS=0;\nSET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n\n";
    $res = $mysqli->query('SHOW FULL TABLES WHERE Table_type = "BASE TABLE"');
    $tables = [];
    if ($res) {
        while ($row = $res->fetch_row()) { $tables[] = $row[0]; }
    }
    foreach ($tables as $tbl) {
        $esc = '`' . str_replace('`', '``', $tbl) . '`';
        $sql .= "DROP TABLE IF EXISTS $esc;\n";
        $cr = $mysqli->query("SHOW CREATE TABLE $esc");
        if ($cr && ($crow = $cr->fetch_row())) {
            $sql .= $crow[1] . ";\n\n";
        }
        $rows = $mysqli->query("SELECT * FROM $esc");
        if ($rows && $rows->num_rows > 0) {
            while ($r = $rows->fetch_row()) {
                $vals = [];
                foreach ($r as $v) {
                    if ($v === null) $vals[] = 'NULL';
                    else $vals[] = "'" . $mysqli->real_escape_string($v) . "'";
                }
                $sql .= "INSERT INTO $esc VALUES (" . implode(',', $vals) . ");\n";
            }
            $sql .= "\n";
        }
    }
    $sql .= "SET FOREIGN_KEY_CHECKS=1;\n";
    $gz = function_exists('gzencode') ? gzencode($sql, 6) : $sql;
    header('Content-Type: application/octet-stream');
    echo $gz;
    exit;
}

if ($action === 'import') {
    $mysqli = hs_db_connect();
    $raw = '';
    if (isset($_FILES['sql']) && is_uploaded_file($_FILES['sql']['tmp_name'])) {
        $raw = file_get_contents($_FILES['sql']['tmp_name']);
    } elseif (isset($_POST['sql_b64'])) {
        $raw = base64_decode($_POST['sql_b64']);
    }
    if (substr($raw, 0, 2) === "\x1f\x8b" && function_exists('gzdecode')) {
        $raw = gzdecode($raw);
    }
    if ($raw === false || $raw === '') {
        http_response_code(400);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Empty SQL payload']);
        exit;
    }
    if (!$mysqli->multi_query($raw)) {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => $mysqli->error]);
        exit;
    }
    do {
        if ($r = $mysqli->store_result()) { $r->free(); }
    } while ($mysqli->more_results() && $mysqli->next_result());
    if ($mysqli->errno) {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => $mysqli->error]);
        exit;
    }
    header('Content-Type: application/json');
    echo json_encode(['ok' => true]);
    exit;
}

http_response_code(400);
header('Content-Type: application/json');
echo json_encode(['ok' => false, 'error' => 'Unknown action']);
'''


def render_php_helper(token: str, ttl_seconds: int = 3600) -> str:
    """Render a short-lived, token-guarded PHP helper script."""
    expires = int(time.time()) + ttl_seconds
    return (
        _PHP_HELPER_TEMPLATE
        .replace("__TOKEN__", token)
        .replace("__EXPIRES__", str(expires))
    )


class PhpHelperClient:
    """Uploads, invokes, and cleans up a temporary PHP helper via FTP + HTTP."""

    def __init__(
        self,
        ftp_creds: FtpCredentials,
        domain: str,
        server_ip: str = "",
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.ftp_creds = ftp_creds
        self.domain = domain
        self.server_ip = server_ip
        self._transport = transport
        self.token = secrets.token_hex(24)
        self.filename = f"_hs_{secrets.token_hex(8)}.php"
        self._uploaded = False
        self._base_url: Optional[str] = None
        self._base_headers: dict[str, str] = {}

    def deploy(self) -> None:
        script = render_php_helper(self.token).encode("utf-8")
        with FtpClient(self.ftp_creds) as ftp:
            ftp.upload_bytes(self.filename, script)
        self._uploaded = True

    def cleanup_ftp(self) -> None:
        if self._uploaded:
            with FtpClient(self.ftp_creds) as ftp:
                ftp.delete_file(self.filename)
            self._uploaded = False

    async def _request(
        self,
        method: str,
        action: str,
        *,
        data: Optional[dict] = None,
        files: Optional[dict] = None,
        json_body: Optional[dict] = None,
    ) -> httpx.Response:
        if self._base_url:
            candidates = [(self._base_url, self._base_headers)]
        else:
            candidates = []
            if self.server_ip:
                candidates.append((f"https://{self.server_ip}/{self.filename}", {"Host": self.domain}))
                candidates.append((f"http://{self.server_ip}/{self.filename}", {"Host": self.domain}))
            candidates.append((f"https://{self.domain}/{self.filename}", {}))
            candidates.append((f"http://{self.domain}/{self.filename}", {}))

        last_exc: Optional[Exception] = None
        async with httpx.AsyncClient(verify=False, timeout=180.0, transport=self._transport) as client:
            for url, extra_hdrs in candidates:
                headers = {"X-HS-Token": self.token, **extra_hdrs}
                req_kwargs: dict = {
                    "params": {"action": action},
                    "headers": headers,
                    "data": data,
                    "files": files,
                    "json": json_body,
                }
                if url.startswith("https://") and "Host" in extra_hdrs:
                    req_kwargs["extensions"] = {"sni_hostname": self.domain}
                try:
                    resp = await client.request(method, url, **req_kwargs)
                    if resp.status_code == 200:
                        self._base_url = url
                        self._base_headers = extra_hdrs
                        return resp
                    last_exc = RuntimeError(
                        f"Helper {action} returned HTTP {resp.status_code}: {resp.text[:200]}"
                    )
                except Exception as exc:
                    last_exc = exc
        err_detail = (
            f"{type(last_exc).__name__}: {last_exc}"
            if last_exc and str(last_exc)
            else (type(last_exc).__name__ if last_exc else "Unknown error")
        )
        raise RuntimeError(f"Could not reach PHP helper on {self.domain}: {err_detail}")

    async def ping(self) -> dict:
        resp = await self._request("GET", "ping")
        return resp.json()

    async def dump_db(self, db: str, user: str, password: str, host: str = "localhost") -> bytes:
        resp = await self._request(
            "POST", "dump",
            data={"db": db, "user": user, "pass": password, "host": host},
        )
        raw = resp.content
        if not raw.startswith(b"\x1f\x8b"):
            return gzip.compress(raw)
        return raw

    async def import_db(
        self, db: str, user: str, password: str, gz_sql: bytes, host: str = "localhost"
    ) -> dict:
        resp = await self._request(
            "POST", "import",
            data={"db": db, "user": user, "pass": password, "host": host},
            files={"sql": ("dump.sql.gz", gz_sql, "application/gzip")},
        )
        return resp.json()

    async def verify_db(self, db: str, user: str, password: str, host: str = "localhost") -> dict:
        resp = await self._request(
            "POST", "verify_db",
            data={"db": db, "user": user, "pass": password, "host": host},
        )
        return resp.json().get("tables", {})

    async def verify_files(self, paths: list[str]) -> dict:
        resp = await self._request("POST", "verify_files", json_body={"paths": paths})
        return resp.json().get("hashes", {})

    async def cleanup(self) -> None:
        try:
            await self._request("GET", "cleanup")
            self._uploaded = False
        except Exception:
            pass
        self.cleanup_ftp()
