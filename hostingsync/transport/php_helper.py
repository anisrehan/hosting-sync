"""One-shot token-protected PHP helper for API-only zip/DB dump/import and target verification."""
import base64
import gzip
import hashlib
from pathlib import Path
import secrets
import threading
import time
from typing import Callable, Optional
import httpx

from hostingsync.core.models import FtpCredentials
from hostingsync.transport.ftp_relay import FtpClient

_PHP_HELPER_TEMPLATE = r'''<?php
define('HS_TOKEN', '__TOKEN__');
define('HS_EXPIRES', __EXPIRES__);
@set_time_limit(600);
@ini_set('memory_limit', '512M');

function hs_zip_dir() {
    $tmp = function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : '';
    if ($tmp && @is_dir($tmp) && @is_writable($tmp)) {
        return rtrim($tmp, "/\\");
    }
    return __DIR__;
}

function hs_bundle_name() {
    return '_hs_bundle_' . substr(HS_TOKEN, 0, 16) . '.zip';
}

function hs_cleanup_zips() {
    $name = hs_bundle_name();
    foreach ([hs_zip_dir(), __DIR__] as $dir) {
        $p = $dir . DIRECTORY_SEPARATOR . $name;
        if (@is_file($p)) { @unlink($p); }
    }
}

if (time() > HS_EXPIRES) {
    hs_cleanup_zips();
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
    hs_cleanup_zips();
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
        'has_zip' => class_exists('ZipArchive'),
    ]);
    exit;
}

function hs_is_skipped_entry($rel) {
    $clean = ltrim(str_replace('\\', '/', (string)$rel), '/');
    if ($clean === '') return true;
    $parts = explode('/', $clean, 2);
    $first = $parts[0];
    if (strpos($first, '_hs_') === 0) return true;
    return in_array($first, ['.ftpquota', '.well-known', 'cgi-bin', 'plesk-stat'], true);
}

function hs_is_known_config($rel) {
    $norm = strtolower(ltrim(str_replace('\\', '/', $rel), '/'));
    $base = basename($norm);
    if ($base === 'wp-config.php' || $base === '.env' || $base === 'configuration.php') return true;
    if (substr($norm, -15) === 'app/etc/env.php' || substr($norm, -26) === 'sites/default/settings.php') return true;
    return false;
}

if ($action === 'zip_create') {
    header('Content-Type: application/json');
    if (!class_exists('ZipArchive')) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'ZipArchive extension not installed']);
        exit;
    }
    $base = realpath(__DIR__);
    if ($base === false) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Invalid docroot']);
        exit;
    }
    $zip_path = hs_zip_dir() . DIRECTORY_SEPARATOR . hs_bundle_name();
    @unlink($zip_path);
    $zip = new ZipArchive();
    if ($zip->open($zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to open zip archive for writing']);
        exit;
    }
    $self_base = basename(__FILE__);
    $manifest = [];
    $configs_b64 = [];
    $total_bytes = 0;
    $added_count = 0;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );
    $base_len = strlen($base) + 1;
    foreach ($it as $item) {
        if ($item->isLink()) continue;
        $full = $item->getPathname();
        $rel = str_replace(DIRECTORY_SEPARATOR, '/', substr($full, $base_len));
        if ($rel === $self_base || hs_is_skipped_entry($rel)) continue;
        if ($item->isDir()) {
            $zip->addEmptyDir($rel);
        } elseif ($item->isFile()) {
            $sz = @filesize($full);
            if ($sz === false) $sz = 0;
            $zip->addFile($full, $rel);
            $added_count++;
            $manifest[$rel] = ['size' => (int)$sz];
            $total_bytes += $sz;
            if (hs_is_known_config($rel) && $sz <= 1048576) {
                $raw_cfg = @file_get_contents($full);
                if ($raw_cfg !== false) {
                    $configs_b64[$rel] = base64_encode($raw_cfg);
                }
            }
            if ($added_count % 2000 === 0) {
                $zip->close();
                if ($zip->open($zip_path) !== true) {
                    http_response_code(500);
                    echo json_encode(['ok' => false, 'error' => 'Failed to reopen zip archive during batch flush']);
                    exit;
                }
            }
        }
    }
    $zip->close();
    $zip_size = @is_file($zip_path) ? (int)@filesize($zip_path) : 0;
    $zip_sha256 = @is_file($zip_path) ? (string)(@hash_file('sha256', $zip_path) ?: '') : '';
    $flags = defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0;
    echo json_encode([
        'ok' => true,
        'files' => count($manifest),
        'bytes' => $total_bytes,
        'zip_size' => $zip_size,
        'zip_sha256' => $zip_sha256,
        'zip_name' => basename($zip_path),
        'manifest' => count($manifest) ? $manifest : new stdClass(),
        'configs_b64' => count($configs_b64) ? $configs_b64 : new stdClass(),
    ], $flags);
    exit;
}

if ($action === 'zip_download') {
    $name = hs_bundle_name();
    $zip_path = hs_zip_dir() . DIRECTORY_SEPARATOR . $name;
    if (!@is_file($zip_path)) {
        $zip_path = __DIR__ . DIRECTORY_SEPARATOR . $name;
    }
    if (!@is_file($zip_path)) {
        http_response_code(404);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Zip archive not found']);
        exit;
    }
    $total = (int)@filesize($zip_path);
    $offset = (isset($_GET['offset']) && ctype_digit((string)$_GET['offset'])) ? (int)$_GET['offset'] : 0;
    $length = (isset($_GET['length']) && ctype_digit((string)$_GET['length'])) ? (int)$_GET['length'] : 0;
    if ($offset > $total) {
        http_response_code(400);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Invalid download offset']);
        exit;
    }
    $remaining = ($length > 0) ? min($length, $total - $offset) : ($total - $offset);
    $fp = @fopen($zip_path, 'rb');
    if (!$fp) {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Cannot open zip archive']);
        exit;
    }
    if ($offset > 0 && fseek($fp, $offset) !== 0) {
        fclose($fp);
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Failed to seek zip archive']);
        exit;
    }
    @ini_set('zlib.output_compression', 'Off');
    while (ob_get_level()) { ob_end_clean(); }
    header('Content-Type: application/octet-stream');
    header('Content-Encoding: identity');
    header('X-Accel-Buffering: no');
    header('Cache-Control: no-store, no-transform');
    header('Content-Length: ' . $remaining);
    while ($remaining > 0 && !feof($fp)) {
        $to_read = ($remaining > 262144) ? 262144 : $remaining;
        $buf = fread($fp, $to_read);
        if ($buf === false || $buf === '') break;
        echo $buf;
        @flush();
        $remaining -= strlen($buf);
    }
    fclose($fp);
    exit;
}

if ($action === 'zip_extract') {
    header('Content-Type: application/json');
    if (!class_exists('ZipArchive')) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'ZipArchive extension not installed']);
        exit;
    }
    $raw = file_get_contents('php://input');
    $payload = json_decode($raw, true);
    $zip_name = isset($payload['zip_name']) ? (string)$payload['zip_name'] : '';
    $start = isset($payload['start']) ? max(0, (int)$payload['start']) : 0;
    $limit = isset($payload['limit']) ? max(0, (int)$payload['limit']) : 0;
    $expected_sha256 = isset($payload['expected_sha256']) ? trim((string)$payload['expected_sha256']) : '';
    $expected_size = isset($payload['expected_size']) ? max(0, (int)$payload['expected_size']) : 0;
    if (!preg_match('/^_hs_[a-f0-9]+\.zip$/', $zip_name)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid zip_name']);
        exit;
    }
    $zip_path = __DIR__ . DIRECTORY_SEPARATOR . $zip_name;
    if (!@is_file($zip_path)) {
        http_response_code(404);
        echo json_encode(['ok' => false, 'error' => 'Uploaded zip archive not found']);
        exit;
    }
    if ($start === 0 && $expected_sha256 !== '') {
        $actual_sha256 = (string)(@hash_file('sha256', $zip_path) ?: '');
        if (!hash_equals(strtolower($expected_sha256), strtolower($actual_sha256))) {
            $actual_size = (int)(@filesize($zip_path) ?: 0);
            @unlink($zip_path);
            http_response_code(422);
            echo json_encode([
                'ok' => false,
                'error' => 'Zip archive SHA-256 mismatch (expected '
                    . substr($expected_sha256, 0, 12) . '..., got '
                    . substr($actual_sha256, 0, 12) . '..., actual_size='
                    . $actual_size . ', expected_size=' . $expected_size . ')',
            ]);
            exit;
        }
    }
    $zip = new ZipArchive();
    if ($zip->open($zip_path) !== true) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to open uploaded zip archive']);
        exit;
    }
    $num = (int)$zip->numFiles;
    if ($start === 0) {
        for ($i = 0; $i < $num; $i++) {
            $entry = $zip->getNameIndex($i);
            $norm = str_replace('\\', '/', (string)$entry);
            if (strpos($norm, '..') !== false || substr($norm, 0, 1) === '/') {
                $zip->close();
                @unlink($zip_path);
                http_response_code(400);
                echo json_encode(['ok' => false, 'error' => 'Unsafe path in zip archive']);
                exit;
            }
        }
    }
    $base = realpath(__DIR__);
    if ($base === false) {
        $zip->close();
        @unlink($zip_path);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Invalid docroot']);
        exit;
    }
    if ($num === 0 || $start >= $num) {
        $zip->close();
        @unlink($zip_path);
        echo json_encode([
            'ok' => true,
            'files' => 0,
            'extracted' => 0,
            'next_index' => $num,
            'total' => $num,
            'done' => true,
            'manifest' => new stdClass(),
            'errors' => [],
        ]);
        exit;
    }
    $end = ($limit > 0) ? min($num, $start + $limit) : $num;
    $self_base = basename(__FILE__);
    $manifest = [];
    $errors = [];
    $extracted_count = 0;
    for ($i = $start; $i < $end; $i++) {
        $entry = $zip->getNameIndex($i);
        if ($entry === false) {
            continue;
        }
        $norm = ltrim(str_replace('\\', '/', (string)$entry), '/');
        if ($norm === '' || strpos($norm, '..') !== false || $norm === $self_base || hs_is_skipped_entry($norm)) {
            continue;
        }
        $full = $base . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, rtrim($norm, '/'));
        if (substr($norm, -1) === '/') {
            if (!@is_dir($full)) {
                @mkdir($full, 0755, true);
            }
            $extracted_count++;
            continue;
        }
        if (@is_dir($full)) {
            continue;
        }
        $parent = dirname($full);
        if ($parent && !@is_dir($parent)) {
            @mkdir($parent, 0755, true);
        }
        if (@is_file($full) && !@is_writable($full)) {
            @chmod($full, 0644);
        }
        $in = $zip->getStream($entry);
        if ($in === false) {
            $errors[] = $norm . ': failed to open zip entry stream';
            continue;
        }
        $out = @fopen($full, 'wb');
        if ($out === false) {
            fclose($in);
            $last_err = error_get_last();
            $why = ($last_err && isset($last_err['message'])) ? $last_err['message'] : 'cannot open target file for writing';
            $errors[] = $norm . ': ' . $why;
            continue;
        }
        stream_copy_to_stream($in, $out);
        fclose($in);
        fclose($out);
        $extracted_count++;
        if (@is_file($full)) {
            $manifest[$norm] = ['size' => (int)(@filesize($full) ?: 0)];
        }
    }
    $zip->close();
    $done = ($end >= $num);
    if ($done) {
        @unlink($zip_path);
    }
    $flags = defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0;
    echo json_encode([
        'ok' => true,
        'files' => count($manifest),
        'extracted' => $extracted_count,
        'next_index' => $end,
        'total' => $num,
        'done' => $done,
        'manifest' => count($manifest) ? $manifest : new stdClass(),
        'errors' => $errors,
    ], $flags);
    exit;
}

if ($action === 'zip_pull') {
    header('Content-Type: application/json');
    $raw = file_get_contents('php://input');
    $payload = json_decode($raw, true);
    $url = isset($payload['url']) ? (string)$payload['url'] : '';
    $tok = isset($payload['token']) ? (string)$payload['token'] : '';
    $host_hdr = isset($payload['host_header']) ? (string)$payload['host_header'] : '';
    $zip_name = isset($payload['zip_name']) ? (string)$payload['zip_name'] : '';
    $offset = isset($payload['offset']) ? max(0, (int)$payload['offset']) : 0;
    $expected_len = isset($payload['expected_len']) ? max(0, (int)$payload['expected_len']) : 0;
    if (!preg_match('/^_hs_[a-f0-9]+\.zip$/', $zip_name) || !preg_match('#^https?://#i', $url)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid url or zip_name']);
        exit;
    }
    $dest = __DIR__ . DIRECTORY_SEPARATOR . $zip_name;
    $part = $dest . '.part';
    @unlink($part);
    $hdrs = ['X-HS-Token: ' . $tok];
    if ($host_hdr !== '') {
        $hdrs[] = 'Host: ' . $host_hdr;
    }
    $err_msg = '';
    $http_code = 0;
    if (function_exists('curl_init')) {
        $fp = @fopen($part, 'wb');
        if (!$fp) {
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'Cannot open target zip part for writing']);
            exit;
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_FILE => $fp,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => false,
            CURLOPT_CONNECTTIMEOUT => 20,
            CURLOPT_TIMEOUT => 300,
            CURLOPT_HTTPHEADER => $hdrs,
        ]);
        $ok_exec = curl_exec($ch);
        $http_code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curl_err = curl_error($ch);
        curl_close($ch);
        fclose($fp);
        if (!$ok_exec || $http_code !== 200) {
            $err_msg = 'curl HTTP ' . $http_code . ($curl_err ? ': ' . $curl_err : '');
        }
    } else {
        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'header' => implode("\r\n", $hdrs) . "\r\n",
                'timeout' => 300,
                'ignore_errors' => true,
            ],
            'ssl' => [
                'verify_peer' => false,
                'verify_peer_name' => false,
            ],
        ]);
        $in_fp = @fopen($url, 'rb', false, $ctx);
        if (!$in_fp) {
            $err_msg = 'stream open failed';
        } else {
            if (isset($http_response_header) && is_array($http_response_header) && isset($http_response_header[0])) {
                if (preg_match('/\s(\d{3})\s/', $http_response_header[0], $m)) {
                    $http_code = (int)$m[1];
                }
            }
            $out_fp = @fopen($part, 'wb');
            if (!$out_fp) {
                fclose($in_fp);
                $err_msg = 'Cannot open target zip part for writing';
            } else {
                stream_copy_to_stream($in_fp, $out_fp);
                fclose($out_fp);
                fclose($in_fp);
                if ($http_code !== 200) {
                    $err_msg = 'HTTP ' . $http_code;
                }
            }
        }
    }
    $got = @is_file($part) ? (int)@filesize($part) : 0;
    if ($err_msg === '' && $expected_len > 0 && $got !== $expected_len) {
        $err_msg = 'Expected ' . $expected_len . ' bytes, got ' . $got;
    }
    if ($err_msg !== '' || $got <= 0) {
        @unlink($part);
        if ($offset === 0) {
            @unlink($dest);
        }
        http_response_code(502);
        echo json_encode(['ok' => false, 'error' => $err_msg !== '' ? $err_msg : 'Downloaded slice is empty']);
        exit;
    }
    $in_part = @fopen($part, 'rb');
    $out_mode = ($offset === 0) ? 'wb' : 'c+b';
    $out_dest = @fopen($dest, $out_mode);
    if (!$in_part || !$out_dest) {
        if ($in_part) fclose($in_part);
        if ($out_dest) fclose($out_dest);
        @unlink($part);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Cannot assemble pulled zip slice']);
        exit;
    }
    if ($offset > 0 && fseek($out_dest, $offset) !== 0) {
        fclose($in_part);
        fclose($out_dest);
        @unlink($part);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to seek target zip file']);
        exit;
    }
    stream_copy_to_stream($in_part, $out_dest);
    fclose($in_part);
    fclose($out_dest);
    @unlink($part);
    $sz = @is_file($dest) ? (int)@filesize($dest) : 0;
    echo json_encode(['ok' => true, 'written' => $got, 'bytes' => $sz]);
    exit;
}

if ($action === 'zip_upload_chunk') {
    header('Content-Type: application/json');
    $zip_name = isset($_GET['zip_name']) ? (string)$_GET['zip_name'] : '';
    $offset_raw = isset($_GET['offset']) ? (string)$_GET['offset'] : '0';
    if (!preg_match('/^_hs_[a-f0-9]+\.zip$/', $zip_name) || !ctype_digit($offset_raw)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid zip_name or offset']);
        exit;
    }
    $offset = (int)$offset_raw;
    $chunk = file_get_contents('php://input');
    if ($chunk === false) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Failed to read chunk']);
        exit;
    }
    $dest = __DIR__ . DIRECTORY_SEPARATOR . $zip_name;
    $mode = ($offset === 0) ? 'wb' : 'c+b';
    $fh = @fopen($dest, $mode);
    if (!$fh) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Cannot open zip chunk destination']);
        exit;
    }
    if ($offset > 0 && fseek($fh, $offset) !== 0) {
        fclose($fh);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to seek zip destination']);
        exit;
    }
    $written = fwrite($fh, $chunk);
    fclose($fh);
    $sz = @is_file($dest) ? (int)@filesize($dest) : 0;
    echo json_encode(['ok' => true, 'written' => (int)$written, 'size' => $sz]);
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
        ftp_creds: Optional[FtpCredentials],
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

    def render_script(self) -> str:
        return render_php_helper(self.token)

    def mark_deployed(self) -> None:
        self._uploaded = True

    def deploy(self) -> None:
        if not self.ftp_creds:
            raise RuntimeError("No FTP credentials configured for PHP helper deploy.")
        script = self.render_script().encode("utf-8")
        with FtpClient(self.ftp_creds) as ftp:
            ftp.upload_bytes(self.filename, script)
        self._uploaded = True

    def cleanup_ftp(self) -> None:
        if self._uploaded and self.ftp_creds:
            with FtpClient(self.ftp_creds) as ftp:
                ftp.delete_file(self.filename)
            self._uploaded = False

    def _candidates(self) -> list[tuple[str, dict[str, str]]]:
        if self._base_url:
            return [(self._base_url, self._base_headers)]
        candidates: list[tuple[str, dict[str, str]]] = []
        if self.server_ip:
            candidates.append((f"https://{self.server_ip}/{self.filename}", {"Host": self.domain}))
            candidates.append((f"http://{self.server_ip}/{self.filename}", {"Host": self.domain}))
        candidates.append((f"https://{self.domain}/{self.filename}", {}))
        candidates.append((f"http://{self.domain}/{self.filename}", {}))
        return candidates

    def _helper_timeout(self) -> httpx.Timeout:
        return httpx.Timeout(connect=30.0, read=600.0, write=60.0, pool=30.0)

    def _format_last_exc(self, last_exc: Optional[Exception]) -> str:
        if last_exc and str(last_exc):
            return f"{type(last_exc).__name__}: {last_exc}"
        if last_exc:
            return type(last_exc).__name__
        return "Unknown error"

    async def _request(
        self,
        method: str,
        action: str,
        *,
        data: Optional[dict] = None,
        files: Optional[dict] = None,
        json_body: Optional[dict] = None,
    ) -> httpx.Response:
        candidates = self._candidates()
        last_exc: Optional[Exception] = None
        async with httpx.AsyncClient(
            verify=False, timeout=self._helper_timeout(), transport=self._transport
        ) as client:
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
                except Exception as exc:
                    last_exc = exc
                    continue
                if resp.status_code == 200:
                    self._base_url = url
                    self._base_headers = extra_hdrs
                    return resp
                detail = resp.text[:200]
                try:
                    j = resp.json()
                    if isinstance(j, dict) and j.get("error"):
                        detail = str(j["error"])
                except Exception:
                    pass
                if self._base_url:
                    raise RuntimeError(
                        f"PHP helper {action} failed on {self.domain} (HTTP {resp.status_code}): {detail}"
                    )
                last_exc = RuntimeError(
                    f"Helper {action} returned HTTP {resp.status_code}: {detail}"
                )
        raise RuntimeError(f"Could not reach PHP helper on {self.domain}: {self._format_last_exc(last_exc)}")

    async def ping(self) -> dict:
        resp = await self._request("GET", "ping")
        return resp.json()

    async def create_zip(self) -> dict:
        resp = await self._request("POST", "zip_create")
        payload = resp.json()
        if not payload.get("ok"):
            raise RuntimeError(payload.get("error") or "PHP zip_create failed.")
        raw_cfgs = payload.get("configs_b64") or {}
        configs: dict[str, str] = {}
        for rel, b64_val in raw_cfgs.items():
            try:
                configs[rel] = base64.b64decode(b64_val).decode("utf-8", errors="replace")
            except Exception:
                pass
        return {
            "files": int(payload.get("files") or 0),
            "bytes": int(payload.get("bytes") or 0),
            "zip_size": int(payload.get("zip_size") or 0),
            "zip_sha256": str(payload.get("zip_sha256") or ""),
            "zip_name": str(payload.get("zip_name") or ""),
            "manifest": payload.get("manifest") or {},
            "configs": configs,
        }

    async def download_zip(
        self,
        dest_path: Path,
        progress_cb: Optional[Callable[[int, int], None]] = None,
        stop_event: Optional[threading.Event] = None,
        *,
        expected_size: int = 0,
        expected_sha256: str = "",
        chunk_size: int = 8 * 1024 * 1024,
    ) -> int:
        hasher = hashlib.sha256()
        if expected_size > 0:
            async with httpx.AsyncClient(
                verify=False, timeout=self._helper_timeout(), transport=self._transport
            ) as client:
                with Path(dest_path).open("wb") as fh:
                    offset = 0
                    while offset < expected_size:
                        req_len = min(chunk_size, expected_size - offset)
                        slice_ok = False
                        last_exc: Optional[Exception] = None
                        for _attempt in range(3):
                            if stop_event and stop_event.is_set():
                                raise InterruptedError("Zip download stopped by user.")
                            for url, extra_hdrs in self._candidates():
                                headers = {"X-HS-Token": self.token, **extra_hdrs}
                                req_kwargs: dict = {
                                    "params": {
                                        "action": "zip_download",
                                        "offset": str(offset),
                                        "length": str(req_len),
                                    },
                                    "headers": headers,
                                }
                                if url.startswith("https://") and "Host" in extra_hdrs:
                                    req_kwargs["extensions"] = {"sni_hostname": self.domain}
                                try:
                                    async with client.stream("GET", url, **req_kwargs) as resp:
                                        if resp.status_code != 200:
                                            body = await resp.aread()
                                            last_exc = RuntimeError(
                                                f"Helper zip_download returned HTTP {resp.status_code}: {body[:200].decode('utf-8', errors='replace')}"
                                            )
                                            continue
                                        self._base_url = url
                                        self._base_headers = extra_hdrs
                                        buf = bytearray()
                                        async for chunk in resp.aiter_bytes(65536):
                                            if stop_event and stop_event.is_set():
                                                raise InterruptedError("Zip download stopped by user.")
                                            buf.extend(chunk)
                                        if len(buf) != req_len:
                                            last_exc = RuntimeError(
                                                f"Zip slice at {offset} truncated: expected {req_len} bytes, got {len(buf)}"
                                            )
                                            continue
                                        fh.write(buf)
                                        hasher.update(buf)
                                        offset += len(buf)
                                        if progress_cb:
                                            progress_cb(offset, expected_size)
                                        slice_ok = True
                                        break
                                except InterruptedError:
                                    raise
                                except Exception as exc:
                                    last_exc = exc
                            if slice_ok:
                                break
                        if not slice_ok:
                            raise RuntimeError(
                                f"Could not download zip from PHP helper on {self.domain}: {self._format_last_exc(last_exc)}"
                            )
            if expected_sha256 and hasher.hexdigest().lower() != expected_sha256.strip().lower():
                raise RuntimeError(
                    f"Downloaded zip SHA-256 mismatch (expected {expected_sha256[:12]}..., got {hasher.hexdigest()[:12]}..., size={offset})"
                )
            return offset

        candidates = self._candidates()
        last_exc = None
        async with httpx.AsyncClient(
            verify=False, timeout=self._helper_timeout(), transport=self._transport
        ) as client:
            for url, extra_hdrs in candidates:
                headers = {"X-HS-Token": self.token, **extra_hdrs}
                req_kwargs = {"params": {"action": "zip_download"}, "headers": headers}
                if url.startswith("https://") and "Host" in extra_hdrs:
                    req_kwargs["extensions"] = {"sni_hostname": self.domain}
                try:
                    async with client.stream("GET", url, **req_kwargs) as resp:
                        if resp.status_code != 200:
                            body = await resp.aread()
                            last_exc = RuntimeError(
                                f"Helper zip_download returned HTTP {resp.status_code}: {body[:200].decode('utf-8', errors='replace')}"
                            )
                            continue
                        self._base_url = url
                        self._base_headers = extra_hdrs
                        total_hdr = resp.headers.get("content-length")
                        total_bytes = int(total_hdr) if (total_hdr and total_hdr.isdigit()) else 0
                        downloaded = 0
                        hasher = hashlib.sha256()
                        with Path(dest_path).open("wb") as fh:
                            async for chunk in resp.aiter_bytes(65536):
                                if stop_event and stop_event.is_set():
                                    raise InterruptedError("Zip download stopped by user.")
                                fh.write(chunk)
                                hasher.update(chunk)
                                downloaded += len(chunk)
                                if progress_cb:
                                    progress_cb(downloaded, total_bytes)
                        if expected_sha256 and hasher.hexdigest().lower() != expected_sha256.strip().lower():
                            raise RuntimeError(
                                f"Downloaded zip SHA-256 mismatch (expected {expected_sha256[:12]}..., got {hasher.hexdigest()[:12]}..., size={downloaded})"
                            )
                        return downloaded
                except InterruptedError:
                    raise
                except Exception as exc:
                    last_exc = exc
        raise RuntimeError(f"Could not download zip from PHP helper on {self.domain}: {self._format_last_exc(last_exc)}")

    async def extract_zip(
        self,
        zip_name: str,
        *,
        start: int = 0,
        limit: int = 0,
        expected_sha256: str = "",
        expected_size: int = 0,
    ) -> dict:
        resp = await self._request(
            "POST",
            "zip_extract",
            json_body={
                "zip_name": zip_name,
                "start": start,
                "limit": limit,
                "expected_sha256": expected_sha256,
                "expected_size": expected_size,
            },
        )
        payload = resp.json()
        if not payload.get("ok"):
            raise RuntimeError(payload.get("error") or "PHP zip_extract failed.")
        return {
            "files": int(payload.get("files") or 0),
            "extracted": int(payload.get("extracted") or 0),
            "next_index": int(payload.get("next_index") or 0),
            "total": int(payload.get("total") or 0),
            "done": bool(payload.get("done", True)),
            "manifest": payload.get("manifest") or {},
            "errors": payload.get("errors") or [],
        }

    def get_download_targets(self) -> list[tuple[str, str, str]]:
        primary_url = f"https://{self.domain}/{self.filename}?action=zip_download"
        targets: list[tuple[str, str, str]] = [(primary_url, self.token, "")]
        if self._base_url:
            alt_url = f"{self._base_url}?action=zip_download"
            alt_host = self._base_headers.get("Host", "")
            if (alt_url, self.token, alt_host) not in targets:
                targets.append((alt_url, self.token, alt_host))
        return targets

    async def pull_zip(
        self,
        src_url: str,
        src_token: str,
        zip_name: str,
        host_header: str = "",
        *,
        offset: int = 0,
        expected_len: int = 0,
    ) -> dict:
        resp = await self._request(
            "POST",
            "zip_pull",
            json_body={
                "url": src_url,
                "token": src_token,
                "host_header": host_header,
                "zip_name": zip_name,
                "offset": offset,
                "expected_len": expected_len,
            },
        )
        payload = resp.json()
        if not payload.get("ok"):
            raise RuntimeError(payload.get("error") or "PHP zip_pull failed.")
        return payload

    async def upload_zip_chunked(
        self,
        zip_name: str,
        local_path: Path,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[Callable[[int, int], None]] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> int:
        total = Path(local_path).stat().st_size
        sent = 0
        async with httpx.AsyncClient(
            verify=False, timeout=self._helper_timeout(), transport=self._transport
        ) as client:
            with Path(local_path).open("rb") as fh:
                while True:
                    if stop_event and stop_event.is_set():
                        raise InterruptedError("Chunked zip upload stopped by user.")
                    chunk = fh.read(chunk_size)
                    if not chunk and sent > 0:
                        break
                    offset = sent
                    last_exc: Optional[Exception] = None
                    uploaded_chunk = False
                    for _attempt in range(3):
                        if stop_event and stop_event.is_set():
                            raise InterruptedError("Chunked zip upload stopped by user.")
                        for url, extra_hdrs in self._candidates():
                            headers = {
                                "X-HS-Token": self.token,
                                "Content-Type": "application/octet-stream",
                                **extra_hdrs,
                            }
                            req_kwargs: dict = {
                                "params": {
                                    "action": "zip_upload_chunk",
                                    "zip_name": zip_name,
                                    "offset": str(offset),
                                },
                                "headers": headers,
                                "content": chunk,
                            }
                            if url.startswith("https://") and "Host" in extra_hdrs:
                                req_kwargs["extensions"] = {"sni_hostname": self.domain}
                            try:
                                resp = await client.post(url, **req_kwargs)
                                if resp.status_code == 200 and resp.json().get("ok"):
                                    self._base_url = url
                                    self._base_headers = extra_hdrs
                                    uploaded_chunk = True
                                    break
                                last_exc = RuntimeError(
                                    f"Helper zip_upload_chunk returned HTTP {resp.status_code}: {resp.text[:200]}"
                                )
                            except Exception as exc:
                                last_exc = exc
                        if uploaded_chunk:
                            break
                    if not uploaded_chunk:
                        raise RuntimeError(
                            f"Could not upload zip chunk to PHP helper on {self.domain}: {self._format_last_exc(last_exc)}"
                        )
                    sent += len(chunk)
                    if progress_cb:
                        progress_cb(sent, total)
                    if total == 0:
                        break
        return sent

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
