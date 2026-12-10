"""One-shot token-protected PHP helper for API-only zip/DB dump/import and target verification."""
import asyncio
import base64
import gzip
import hashlib
import io
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Callable, Optional
import httpx

from hostingsync.core.models import FtpCredentials
from hostingsync.transport.ftp_relay import FtpClient


class TargetZipWriteError(RuntimeError):
    """The destination could not write the archive or its staged files."""


class SourceZipWriteError(RuntimeError):
    """The source could not create a temporary archive."""


class PhpHelperRetryableError(RuntimeError):
    """A helper request timed out or the previous request is still running."""

    status_code: Optional[int] = None


class PhpHelperBusyError(PhpHelperRetryableError):
    """The archive lock is held by another helper request."""


class PhpHelperWebServerForbidden(RuntimeError):
    """The web server returned an HTML 403 instead of a helper response."""


class DatabaseAuthenticationError(RuntimeError):
    """MySQL rejected the helper's database credentials."""


_PHP_HELPER_TEMPLATE = r'''<?php
define('HS_TOKEN', '__TOKEN__');
define('HS_EXPIRES', __EXPIRES__);
define('HS_STAGE_ID', '__STAGE_ID__');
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

function hs_target_zip_path() {
    return __DIR__ . DIRECTORY_SEPARATOR . '_hs_' . substr(HS_TOKEN, 0, 16) . '.zip';
}

function hs_batch_stage_path() {
    return HS_STAGE_ID === '' ? hs_target_zip_path() . '.unpack' : __DIR__ . '/_hs_stage_' . HS_STAGE_ID;
}

function hs_cleanup_unpack($stage) {
    if (!is_dir($stage) || is_link($stage) || is_file($stage . '/rollback_failed')) return;
    foreach (new FilesystemIterator($stage, FilesystemIterator::SKIP_DOTS) as $file) {
        if ($file->isDir() && !$file->isLink()) {
            if (preg_match('/^batch\.\d+$/D', $file->getFilename())) hs_cleanup_unpack($file->getPathname());
        } else {
            @unlink($file->getPathname());
        }
    }
    @rmdir($stage);
}

function hs_cleanup_zips() {
    $t = substr(HS_TOKEN, 0, 16);
    $name = hs_bundle_name();
    foreach ([hs_zip_dir(), __DIR__] as $dir) {
        $p = $dir . DIRECTORY_SEPARATOR . $name;
        if (@is_file($p)) { @unlink($p); }
    }
    $dump = hs_zip_dir() . DIRECTORY_SEPARATOR . '_hs_dump_' . $t . '.sql.gz';
    if (@is_file($dump)) { @unlink($dump); }
    $import_base = __DIR__ . DIRECTORY_SEPARATOR . '_hs_import_' . $t;
    foreach (['.sql.gz', '.sql', '.sql.part', '.progress', '.lock'] as $ext) {
        if (@is_file($import_base . $ext)) { @unlink($import_base . $ext); }
    }
    $target = hs_target_zip_path();
    @unlink($target . '.part');
    if (!is_file($target . '.unpack/rollback_failed')) @unlink($target);
    hs_cleanup_unpack($target . '.unpack');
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

if (HS_STAGE_ID !== '' && (in_array($action, [
    'zip_extract', 'zip_publish', 'zip_create', 'zip_release', 'zip_pull', 'zip_upload_chunk', 'cleanup',
], true) || strpos($action, 'zip_checkpoint_') === 0)) {
    // A request from an exited app process may still be unpacking on the host.
    $lock_path = __DIR__ . '/_hs_zip_staging.lock';
    $stage_lock = is_link($lock_path) ? false : @fopen($lock_path, 'c');
    $lock_mode = in_array($action, ['zip_create', 'zip_extract', 'zip_checkpoint_status', 'cleanup'], true)
        ? LOCK_EX | LOCK_NB : LOCK_EX;
    if (!$stage_lock || !@flock($stage_lock, $lock_mode, $would_block)) {
        $busy = !empty($would_block);
        http_response_code($busy ? 409 : 500);
        header('Content-Type: application/json');
        echo json_encode([
            'ok' => false,
            'code' => $busy ? 'archive_busy' : 'archive_lock_failed',
            'error' => $busy ? 'The previous archive request is still running' : 'Cannot lock archive staging',
        ]);
        exit;
    }
}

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

if ($action === 'disk_space') {
    header('Content-Type: application/json');
    $removed = 0;
    foreach (new FilesystemIterator(__DIR__, FilesystemIterator::SKIP_DOTS) as $file) {
        if (!preg_match('/^_hs_[a-f0-9]{16}\.zip(?:\.part|\.unpack)?$/D', $file->getFilename())
            || $file->isLink() || $file->getMTime() >= time() - 7200) continue;
        $path = $file->getPathname();
        if ($file->isDir() && substr($path, -7) === '.unpack') {
            hs_cleanup_unpack($path);
            if (!is_dir($path)) $removed++;
            continue;
        }
        $archive = substr($path, -5) === '.part' ? substr($path, 0, -5) : $path;
        if ($file->isFile() && !is_file($archive . '.unpack/rollback_failed') && @unlink($path)) {
            hs_cleanup_unpack($archive . '.unpack');
            $removed++;
        }
    }
    $free = @disk_free_space(__DIR__);
    echo json_encode(['ok' => true, 'free_bytes' => $free === false ? null : $free, 'removed_archives' => $removed]);
    exit;
}

function hs_is_skipped_entry($rel) {
    $clean = ltrim(str_replace('\\', '/', (string)$rel), '/');
    if ($clean === '') return true;
    $parts = explode('/', $clean, 2);
    $first = $parts[0];
    if (strpos($first, '_hs_') === 0) return true;
    return in_array($first, ['.cagefs', '.ftpquota', '.well-known', 'cgi-bin', 'plesk-stat'], true);
}

function hs_is_known_config($rel) {
    $norm = strtolower(ltrim(str_replace('\\', '/', $rel), '/'));
    $base = basename($norm);
    if (in_array($base, ['wp-config.php', 'config.php', '.env', 'configuration.php'], true)) return true;
    if (substr($norm, -15) === 'app/etc/env.php' || substr($norm, -26) === 'sites/default/settings.php') return true;
    return false;
}

function hs_source_zip_space() {
    $dir = hs_zip_dir();
    $free = @disk_free_space($dir);
    $temp = @stat($dir);
    $docroot = @stat(__DIR__);
    return [
        'zip_free_bytes' => $free === false ? null : $free,
        'zip_on_docroot_device' => !$temp || !$docroot || $temp['dev'] === $docroot['dev'],
    ];
}

function hs_source_entries($base, $paths) {
    if ($paths !== null) {
        foreach ($paths as $rel) {
            if (!is_string($rel) || hs_is_skipped_entry($rel) || strpos($rel, "\\") !== false
                || array_intersect(explode('/', $rel), ['', '.', '..'])) {
                throw new RuntimeException('Invalid source archive path');
            }
            $full = $base . DIRECTORY_SEPARATOR . $rel;
            if (realpath($full) !== $full || (!is_file($full) && !is_dir($full))) {
                throw new RuntimeException('Source path changed while creating ZIP: ' . $rel);
            }
            yield $rel => new SplFileInfo($full);
        }
        return;
    }
    $dir = new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS);
    $filtered = new RecursiveCallbackFilterIterator($dir, function ($item) use ($base) {
        $rel = substr($item->getPathname(), strlen($base) + 1);
        return !hs_is_skipped_entry($rel) && !$item->isLink();
    });
    foreach (new RecursiveIteratorIterator($filtered, RecursiveIteratorIterator::SELF_FIRST) as $item) {
        yield substr($item->getPathname(), strlen($base) + 1) => $item;
    }
}

if ($action === 'zip_inventory' || $action === 'zip_release') {
    header('Content-Type: application/json');
    try {
        $response = ['ok' => true];
        if ($action === 'zip_inventory') {
            $payload = json_decode(file_get_contents('php://input'), true);
            $with_hashes = !empty($payload['with_hashes']);
            $base = realpath(__DIR__);
            if ($base === false) throw new RuntimeException('Invalid docroot');
            $entries = [];
            $fingerprints = [];
            $hashes = [];
            foreach (hs_source_entries($base, null) as $rel => $item) {
                if ($item->isDir()) $entries[$rel] = -1;
                elseif ($item->isFile()) {
                    $entries[$rel] = $item->getSize();
                    $fingerprints[$rel] = $item->getMTime() . ':' . $item->getCTime() . ':' . $item->getInode();
                    if ($with_hashes) {
                        $digest = @hash_file('sha256', $item->getPathname());
                        if ($digest === false) throw new RuntimeException('Cannot hash source file: ' . $rel);
                        $hashes[$rel] = $digest;
                    }
                }
            }
            $response['entries'] = (object)$entries;
            $response['fingerprints'] = (object)$fingerprints;
            $response['hashes'] = (object)$hashes;
        } else {
            $payload = json_decode(file_get_contents('php://input'), true);
            $name = $payload['archive'] ?? hs_bundle_name();
            if (!is_string($name) || !preg_match('/^_hs_bundle_[a-f0-9]{16}\.zip$/D', $name)) {
                throw new RuntimeException('Invalid source ZIP name');
            }
            foreach ([hs_zip_dir(), __DIR__] as $dir) {
                $path = $dir . DIRECTORY_SEPARATOR . $name;
                if (is_file($path) && !@unlink($path)) throw new RuntimeException('Cannot release source ZIP');
            }
        }
        echo json_encode($response + hs_source_zip_space(), JSON_THROW_ON_ERROR);
    } catch (Throwable $error) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => $error->getMessage()]);
    }
    exit;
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
    $paths = null;
    $raw = file_get_contents('php://input');
    if ($raw !== '') {
        $payload = json_decode($raw, true);
        if (!isset($payload['paths']) || !is_array($payload['paths']) || !$payload['paths']) {
            http_response_code(400);
            echo json_encode(['ok' => false, 'error' => 'Invalid source ZIP selection']);
            exit;
        }
        $paths = $payload['paths'];
    }
    $zip_dir = hs_zip_dir();
    $owner = function_exists('posix_geteuid') ? posix_geteuid() : @fileowner(__FILE__);
    foreach (new FilesystemIterator($zip_dir, FilesystemIterator::SKIP_DOTS) as $file) {
        if (preg_match('/^_hs_bundle_[a-f0-9]{16}\.zip$/D', $file->getFilename())
            && $file->isFile() && !$file->isLink() && $file->getOwner() === $owner
            && $file->getMTime() < time() - 7200) {
            @unlink($file->getPathname());
        }
    }
    $zip_path = $zip_dir . DIRECTORY_SEPARATOR . hs_bundle_name();
    @unlink($zip_path);
    $zip = new ZipArchive();
    if ($zip->open($zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'code' => 'source_zip_write_failed', 'error' => 'Failed to open zip archive for writing']);
        exit;
    }
    $manifest = [];
    $configs_b64 = [];
    $total_bytes = 0;
    $added_count = 0;
    try {
        foreach (hs_source_entries($base, $paths) as $rel => $item) {
            $full = $item->getPathname();
            if ($item->isDir()) {
                if (!$zip->addEmptyDir($rel)) throw new RuntimeException('Failed to add directory to source zip: ' . $rel);
            } elseif ($item->isFile()) {
                $sz = @filesize($full);
                if ($sz === false) $sz = 0;
                if (!$zip->addFile($full, $rel)) {
                    throw new RuntimeException('Failed to add file to source zip: ' . $rel);
                }
                $zip->setCompressionName($rel, ZipArchive::CM_DEFLATE, 1);
                $added_count++;
                $manifest[$rel] = ['size' => (int)$sz];
                $total_bytes += $sz;
                if (hs_is_known_config($rel) && $sz <= 1048576) {
                    $raw_cfg = @file_get_contents($full);
                    if ($raw_cfg !== false) {
                        $configs_b64[$rel] = base64_encode($raw_cfg);
                    }
                }
                if ($paths === null && $added_count % 2000 === 0) {
                    if (!$zip->close() || $zip->open($zip_path) !== true) {
                        @unlink($zip_path);
                        http_response_code(500);
                        echo json_encode(['ok' => false, 'error' => 'Failed to reopen zip archive during batch flush']);
                        exit;
                    }
                }
            }
        }
    } catch (Throwable $error) {
        @$zip->close();
        @unlink($zip_path);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => $error->getMessage()]);
        exit;
    }
    if (!@$zip->close()) {
        @unlink($zip_path);
        http_response_code(500);
        echo json_encode([
            'ok' => false, 'code' => 'source_zip_write_failed',
            'error' => 'Failed to finish source ZIP. Check available disk space.',
        ]);
        exit;
    }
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
        'manifest' => (object)$manifest,
        'configs_b64' => (object)$configs_b64,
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

function hs_make_target_dir($root, $relative, &$created) {
    $path = $root;
    if ($relative === '.') return;
    foreach (explode('/', $relative) as $name) {
        $path .= '/' . $name;
        if (is_link($path)) throw new RuntimeException('Target directory is a symbolic link: ' . $relative);
        if (is_dir($path)) continue;
        if (!@mkdir($path, 0755)) throw new RuntimeException('Cannot create target directory: ' . $relative);
        $created[] = $path;
    }
}

function hs_zip_entries($zip, $stage) {
    for ($i = 0; $i < $zip->numFiles; $i++) {
        yield [str_replace('\\', '/', (string)$zip->getNameIndex($i)), $stage . '/file.' . $i];
    }
}

function hs_is_safe_archive_path($name) {
    $trimmed = rtrim($name, '/');
    return $trimmed !== '' && $name[0] !== '/' && strpos($name, '//') === false
        && strpos($name, "\\") === false && strpos($name, "\0") === false
        && !array_intersect(explode('/', $trimmed), ['.', '..']);
}

function hs_staged_entries($stage, $batch_ids) {
    foreach ($batch_ids as $batch) {
        $dir = $stage . '/batch.' . $batch;
        if (is_link($dir) || is_link($dir . '/index')) {
            throw new RuntimeException('Invalid staged archive batch: ' . $batch);
        }
        $raw = @file_get_contents($dir . '/index');
        if ($raw === false) throw new RuntimeException('Missing staged archive batch: ' . $batch);
        $index = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        $entries = $index['entries'] ?? $index;
        foreach ($entries as $i => $entry) yield [$entry, $dir . '/file.' . $i];
    }
}

function hs_publish_entries($entries, $stage, $base, $checkpoint = false) {
    $created = [];
    $published = [];
    $backups = [];
    $marker = $stage . '/rollback_failed';
    if (!@touch($marker)) throw new RuntimeException('Cannot prepare archive publishing');
    try {
        foreach ($entries as [$entry, $staged]) {
            if (!hs_is_safe_archive_path($entry)) throw new RuntimeException('Unsafe path in staged archive');
            if (hs_is_skipped_entry($entry)) continue;
            if (substr($entry, -1) === '/') {
                hs_make_target_dir($base, rtrim($entry, '/'), $created);
                continue;
            }
            if (!is_file($staged) || is_link($staged)) throw new RuntimeException('Invalid staged file: ' . $entry);
            hs_make_target_dir($base, dirname($entry), $created);
            $target = $base . '/' . $entry;
            if (isset($published[$target])) throw new RuntimeException('Duplicate file in archive: ' . $entry);
            if (is_link($target) || is_dir($target)) throw new RuntimeException('Target path conflicts with archive: ' . $entry);
            if (file_exists($target)) {
                $backup = $stage . '/backup.' . count($backups);
                if (!@rename($target, $backup)) throw new RuntimeException('Cannot back up existing file: ' . $entry);
                $backups[$target] = $backup;
            }
            if (!@rename($staged, $target)) throw new RuntimeException('Cannot publish staged file: ' . $entry);
            $published[$target] = $staged;
        }
        if ($checkpoint && !@rename($marker, $stage . '/published')) {
            throw new RuntimeException('Cannot record archive publication');
        }
    } catch (Throwable $error) {
        $restored = true;
        foreach (array_reverse($published, true) as $path => $staged) {
            if ($checkpoint) {
                if (!@rename($path, $staged)) $restored = false;
            } elseif (!isset($backups[$path]) && !@unlink($path)) {
                $restored = false;
            }
        }
        foreach ($backups as $path => $backup) {
            if (!@rename($backup, $path)) $restored = false;
        }
        foreach (array_reverse($created) as $path) @rmdir($path);
        if (!$restored) throw new RuntimeException($error->getMessage() . '; recovery files retained in ' . basename($stage));
        @unlink($marker);
        throw $error;
    }
    if (!$checkpoint) @unlink($marker);
}

class HsZipWriteError extends RuntimeException {}

function hs_extract_large_entry($zip, $entry, $temp, $size, $deadline) {
    $block_size = 4 * 1024 * 1024;
    if (is_link($temp)) throw new HsZipWriteError('Invalid partial archive entry: ' . $entry);
    $offset = is_file($temp) ? @filesize($temp) : 0;
    if ($offset === false || $offset > $size) throw new HsZipWriteError('Invalid partial archive size: ' . $entry);
    if ($offset === $size) return $offset;

    $in = $zip->getStream($entry);
    if ($in === false) throw new RuntimeException('Cannot read archive entry: ' . $entry);
    try {
        // ZIP entry streams may be non-seekable. Discard the decompressed prefix
        // without writing it again before resuming the partial file.
        $remaining = $offset;
        while ($remaining > 0) {
            $data = fread($in, min($block_size, $remaining));
            if ($data === false || $data === '') throw new RuntimeException('Cannot resume archive entry: ' . $entry);
            $remaining -= strlen($data);
        }
        $out = @fopen($temp, $offset === 0 ? 'wb' : 'ab');
        if ($out === false) throw new HsZipWriteError('Cannot stage archive entry: ' . $entry);
        $written = 0;
        try {
            $limit = $size - $offset;
            while ($written < $limit && ($written === 0 || microtime(true) < $deadline)) {
                $length = min($block_size, $limit - $written);
                if (@stream_copy_to_stream($in, $out, $length) !== $length) {
                    throw new HsZipWriteError('Incomplete write while unpacking: ' . $entry);
                }
                $written += $length;
            }
        } finally {
            $closed = fclose($out);
        }
        if (!$closed) throw new HsZipWriteError('Cannot close staged archive entry: ' . $entry);
        return $offset + $written;
    } finally {
        fclose($in);
    }
}

function hs_batch_receipt($dir) {
    if (!is_dir($dir) || is_link($dir) || is_link($dir . '/index')) return null;
    $raw = @file_get_contents($dir . '/index');
    $index = $raw === false ? null : json_decode($raw, true);
    if (!isset($index['sha256'], $index['sizes'])) return null;
    foreach ($index['sizes'] as $i => $size) {
        if ($size === null) continue;
        $file = $dir . '/file.' . $i;
        if (is_link($file) || !is_file($file) || @filesize($file) !== $size) return null;
    }
    return $index;
}

if (in_array($action, ['zip_checkpoint_status', 'zip_checkpoint_discard', 'zip_checkpoint_release'], true)) {
    header('Content-Type: application/json');
    try {
        $stage = hs_batch_stage_path();
        if (HS_STAGE_ID === '' || is_link($stage) || is_file($stage . '/rollback_failed')) {
            throw new RuntimeException('Archive staging requires recovery: ' . basename($stage));
        }
        $published = is_file($stage . '/published');
        $response = ['ok' => true, 'published' => $published];
        if ($action === 'zip_checkpoint_status') {
            $payload = json_decode(file_get_contents('php://input'), true);
            $old_archive = $payload['archive'] ?? '';
            if ($old_archive !== '') {
                if (!is_string($old_archive) || !preg_match('/^_hs_[a-f0-9]{16}\.zip$/D', $old_archive)) {
                    throw new RuntimeException('Invalid previous target ZIP name');
                }
                foreach ([$old_archive, $old_archive . '.part'] as $name) {
                    $path = __DIR__ . DIRECTORY_SEPARATOR . $name;
                    if (is_file($path) && !@unlink($path)) throw new RuntimeException('Cannot release previous target ZIP');
                }
            }
            $batches = [];
            if (is_dir($stage) && !$published) {
                foreach (new FilesystemIterator($stage, FilesystemIterator::SKIP_DOTS) as $item) {
                    if (preg_match('/^batch\.(\d+)$/D', $item->getFilename(), $m)) {
                        $batches[(int)$m[1]] = hs_batch_receipt($item->getPathname())['sha256'] ?? null;
                    }
                }
            }
            $response['batches'] = (object)$batches;
        } elseif ($action === 'zip_checkpoint_discard' && !$published) {
            $payload = json_decode(file_get_contents('php://input'), true);
            foreach (($payload['batch_ids'] ?? []) as $batch) {
                if (!is_int($batch) || $batch < 0) throw new RuntimeException('Invalid archive batch');
                $dir = $stage . '/batch.' . $batch;
                hs_cleanup_unpack($dir);
                if (file_exists($dir) || is_link($dir)) throw new RuntimeException('Cannot clear incomplete archive batch');
            }
        } elseif ($action === 'zip_checkpoint_release' && $published) {
            hs_cleanup_unpack($stage);
            if (is_dir($stage)) throw new RuntimeException('Cannot release published archive staging');
        }
        echo json_encode($response, JSON_THROW_ON_ERROR);
    } catch (Throwable $error) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => $error->getMessage()]);
    }
    exit;
}

if ($action === 'zip_publish') {
    header('Content-Type: application/json');
    $payload = json_decode(file_get_contents('php://input'), true);
    $batch_count = $payload['batch_count'] ?? 0;
    $stage = hs_batch_stage_path();
    try {
        $base = realpath(__DIR__);
        if ($base === false || !is_dir($stage) || is_link($stage) || is_file($stage . '/rollback_failed')) {
            throw new RuntimeException('Invalid staged archive publication');
        }
        if (HS_STAGE_ID !== '' && is_file($stage . '/published')) {
            echo json_encode(['ok' => true]);
            exit;
        }
        $batch_ids = $payload['batch_ids'] ?? (is_int($batch_count) && $batch_count > 0 ? range(0, $batch_count - 1) : []);
        if (!is_array($batch_ids) || !$batch_ids) throw new RuntimeException('No staged archive batches supplied');
        foreach ($batch_ids as $batch) {
            if (!is_int($batch) || $batch < 0) throw new RuntimeException('Invalid archive batch');
        }
        hs_publish_entries(hs_staged_entries($stage, $batch_ids), $stage, $base, HS_STAGE_ID !== '');
        if (HS_STAGE_ID === '') hs_cleanup_unpack($stage);
        echo json_encode(['ok' => true]);
    } catch (Throwable $error) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => $error->getMessage()]);
    }
    exit;
}

if ($action === 'zip_extract' || $action === 'zip_verify') {
    header('Content-Type: application/json');
    if ($action === 'zip_extract' && !class_exists('ZipArchive')) {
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
    $batch = $payload['batch'] ?? null;
    if (!preg_match('/^_hs_[a-f0-9]+\.zip$/', $zip_name)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid zip_name']);
        exit;
    }
    $zip_path = __DIR__ . DIRECTORY_SEPARATOR . $zip_name;
    if ($batch !== null && (!is_int($batch) || $batch < 0 || $zip_path !== hs_target_zip_path())) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid archive batch']);
        exit;
    }
    $resumable = $batch !== null && HS_STAGE_ID !== '';
    $root_stage = $batch === null ? $zip_path . '.unpack' : hs_batch_stage_path();
    $stage = $batch === null ? $root_stage : $root_stage . '/batch.' . $batch;
    $archive_id = $zip_name . ':' . strtolower($expected_sha256);
    $known_archive = false;
    if ($resumable && is_dir($stage) && !is_link($root_stage) && !is_link($stage)) {
        $known_archive = @file_get_contents($stage . '/archive') === $archive_id;
        if ($known_archive && is_file($stage . '/index')) {
            $receipt = hs_batch_receipt($stage);
            if ($receipt !== null && $receipt['sha256'] === $expected_sha256) {
                $manifest = [];
                foreach ($receipt['sizes'] as $i => $size) {
                    if ($size !== null) $manifest[$receipt['entries'][$i]] = ['size' => $size];
                }
                if (is_file($zip_path) && !@unlink($zip_path)) {
                    http_response_code(500);
                    echo json_encode(['ok' => false, 'error' => 'Cannot release staged ZIP on the target']);
                    exit;
                }
                $total = count($receipt['entries']);
                echo json_encode([
                    'ok' => true, 'files' => count($manifest), 'extracted' => $total, 'next_index' => $total,
                    'total' => $total, 'done' => true, 'manifest' => (object)$manifest, 'errors' => [],
                ]);
                exit;
            }
        }
    }
    if ($resumable && (!preg_match('/^[a-f0-9]{64}$/iD', $expected_sha256) || (!$known_archive && $start > 0))) {
        http_response_code(409);
        echo json_encode(['ok' => false, 'error' => 'ZIP extraction checkpoint does not match the archive']);
        exit;
    }
    if (!@is_file($zip_path)) {
        http_response_code(404);
        echo json_encode(['ok' => false, 'error' => 'Uploaded zip archive not found']);
        exit;
    }
    if ($action === 'zip_verify' || ($start === 0 && !$known_archive)) {
        $actual_size = (int)(@filesize($zip_path) ?: 0);
        $actual_sha256 = $expected_sha256 !== '' ? (string)(@hash_file('sha256', $zip_path) ?: '') : '';
        $error = '';
        if ($expected_sha256 !== '' && !hash_equals(strtolower($expected_sha256), $actual_sha256)) {
            $error = 'Zip archive SHA-256 mismatch (expected '
                . substr($expected_sha256, 0, 12) . '..., got '
                . substr($actual_sha256, 0, 12) . '..., actual_size='
                . $actual_size . ', expected_size=' . $expected_size . ')';
        } elseif ($expected_size > 0 && $actual_size !== $expected_size) {
            $error = 'Zip archive size mismatch (actual_size=' . $actual_size . ', expected_size=' . $expected_size . ')';
        }
        if ($error !== '') {
            @unlink($zip_path);
            http_response_code(422);
            echo json_encode(['ok' => false, 'error' => $error]);
            exit;
        }
    }
    if ($action === 'zip_verify') {
        echo json_encode(['ok' => true]);
        exit;
    }
    $zip = new ZipArchive();
    if ($zip->open($zip_path) !== true) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to open uploaded zip archive']);
        exit;
    }
    $num = (int)$zip->numFiles;
    if ($start === 0 && !$known_archive) {
        for ($i = 0; $i < $num; $i++) {
            $entry = $zip->getNameIndex($i);
            $norm = str_replace('\\', '/', (string)$entry);
            if (!hs_is_safe_archive_path($norm)) {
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
    $manifest = [];
    $extracted_count = 0;
    $partial_bytes = 0;
    try {
        if ($batch !== null && ((!is_dir($root_stage) && !@mkdir($root_stage, 0700)) || is_link($root_stage))) {
            throw new HsZipWriteError('Cannot create migration staging directory');
        }
        if ($start === 0 && !$known_archive && !@mkdir($stage, 0700)) {
            if ($batch !== null && is_file($stage . '/index')) throw new RuntimeException('Archive batch already staged');
            throw new HsZipWriteError('Cannot create archive staging directory');
        }
        if (!is_dir($stage) || is_link($stage)) throw new RuntimeException('Archive staging directory is missing');
        if ($resumable && !$known_archive && @file_put_contents($stage . '/archive', $archive_id) !== strlen($archive_id)) {
            throw new HsZipWriteError('Cannot record archive extraction state');
        }
        $deadline = microtime(true) + 20;
        for ($i = $start; $i < $end; $i++) {
            if ($resumable && $i > $start && microtime(true) >= $deadline) break;
            $entry = $zip->getNameIndex($i);
            $norm = str_replace('\\', '/', (string)$entry);
            if (hs_is_skipped_entry($norm)) continue;
            $extracted_count++;
            if (substr($norm, -1) === '/') continue;
            $stat = $zip->statIndex($i);
            if ($stat === false) throw new RuntimeException('Cannot inspect archive entry: ' . $norm);
            $file = $stage . '/file.' . $i;
            if ($resumable && !is_link($file) && is_file($file) && @filesize($file) === $stat['size']) {
                $manifest[$norm] = ['size' => $stat['size']];
                continue;
            }
            $temp = $resumable ? $file . '.part' : $file;
            if ($resumable && $stat['size'] > 32 * 1024 * 1024) {
                $written = hs_extract_large_entry($zip, $entry, $temp, $stat['size'], $deadline);
                if ($written < $stat['size']) {
                    $partial_bytes = $written;
                    break;
                }
                if (!@rename($temp, $file)) throw new HsZipWriteError('Cannot finish archive entry: ' . $norm);
                $manifest[$norm] = ['size' => $written];
                continue;
            }
            if ($resumable) @unlink($temp);
            $in = $zip->getStream($entry);
            if ($in === false) throw new RuntimeException('Cannot read archive entry: ' . $norm);
            $out = @fopen($temp, 'xb');
            if ($out === false) {
                fclose($in);
                throw new HsZipWriteError('Cannot stage archive entry: ' . $norm);
            }
            $written = @stream_copy_to_stream($in, $out);
            fclose($in);
            $closed = fclose($out);
            if (!$closed || $written !== $stat['size'] || ($resumable && !@rename($temp, $file))) {
                throw new HsZipWriteError('Incomplete write while unpacking: ' . $norm);
            }
            $manifest[$norm] = ['size' => $written];
        }
        $end = $i;
        $done = ($end >= $num);
        if ($done && $batch === null) hs_publish_entries(hs_zip_entries($zip, $stage), $stage, $base);
        if ($done && $batch !== null) {
            $entries = [];
            foreach (hs_zip_entries($zip, $stage) as [$entry, $unused]) $entries[] = $entry;
            $sizes = [];
            foreach ($entries as $i => $entry) {
                $sizes[] = hs_is_skipped_entry($entry) || substr($entry, -1) === '/'
                    ? null : $zip->statIndex($i)['size'];
            }
            $index = json_encode(['entries' => $entries, 'sizes' => $sizes, 'sha256' => $expected_sha256], JSON_THROW_ON_ERROR);
            if (@file_put_contents($stage . '/index.part', $index) !== strlen($index)
                || !@rename($stage . '/index.part', $stage . '/index')) {
                throw new HsZipWriteError('Cannot write staged archive index');
            }
        }
    } catch (Throwable $error) {
        $zip->close();
        if (!is_file($stage . '/rollback_failed')) @unlink($zip_path);
        if ($batch === null || !is_file($stage . '/index') || $error instanceof HsZipWriteError) {
            hs_cleanup_unpack($stage);
        }
        http_response_code(500);
        $response = ['ok' => false, 'error' => $error->getMessage()];
        if ($error instanceof HsZipWriteError && !file_exists($zip_path) && !is_dir($stage)) {
            $response['code'] = 'target_zip_write_failed';
        }
        echo json_encode($response);
        exit;
    }
    $zip->close();
    if ($done) {
        if (!@unlink($zip_path) && is_file($zip_path) && $batch !== null) {
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'Cannot release staged ZIP on the target']);
            exit;
        }
        if ($batch === null) hs_cleanup_unpack($stage);
    }
    $flags = defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0;
    echo json_encode([
        'ok' => true,
        'files' => count($manifest),
        'extracted' => $extracted_count,
        'next_index' => $end,
        'partial_bytes' => $partial_bytes,
        'total' => $num,
        'done' => $done,
        'manifest' => (object)$manifest,
        'errors' => [],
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
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => 35,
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
                'timeout' => 35,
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
    $written = @stream_copy_to_stream($in_part, $out_dest);
    fclose($in_part);
    $closed = fclose($out_dest);
    @unlink($part);
    if ($written !== $got || !$closed) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to write complete zip slice']);
        exit;
    }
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
    $length = strlen($chunk);
    if (isset($_SERVER['CONTENT_LENGTH']) && $length !== (int)$_SERVER['CONTENT_LENGTH']) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Incomplete zip chunk body']);
        exit;
    }
    $dest = __DIR__ . DIRECTORY_SEPARATOR . $zip_name;
    $mode = ($offset === 0) ? 'wb' : 'c+b';
    $fh = @fopen($dest, $mode);
    if (!$fh) {
        $response = ['ok' => false, 'error' => 'Cannot open zip chunk destination'];
        if (!file_exists($dest) || @unlink($dest)) $response['code'] = 'target_zip_write_failed';
        http_response_code(500);
        echo json_encode($response);
        exit;
    }
    if ($offset > 0 && $offset > (fstat($fh)['size'] ?? 0)) {
        fclose($fh);
        http_response_code(409);
        echo json_encode(['ok' => false, 'error' => 'Zip chunk offset exceeds the saved archive size']);
        exit;
    }
    if ($offset > 0 && fseek($fh, $offset) !== 0) {
        fclose($fh);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to seek zip destination']);
        exit;
    }
    $written = @fwrite($fh, $chunk);
    $closed = fclose($fh);
    $sz = @is_file($dest) ? (int)@filesize($dest) : 0;
    if (!$closed || $written !== $length || $sz !== $offset + $length) {
        http_response_code(500);
        $response = [
            'ok' => false, 'error' => 'Incomplete zip chunk write',
            'written' => $written, 'size' => $sz,
        ];
        if (!file_exists($dest) || @unlink($dest)) $response['code'] = 'target_zip_write_failed';
        echo json_encode($response);
        exit;
    }
    echo json_encode(['ok' => true, 'written' => $written, 'size' => $sz]);
    exit;
}

if ($action === 'db_upload_chunk') {
    header('Content-Type: application/json');
    $offset_raw = isset($_GET['offset']) ? (string)$_GET['offset'] : '0';
    if (!ctype_digit($offset_raw)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid offset']);
        exit;
    }
    $offset = (int)$offset_raw;
    $chunk = file_get_contents('php://input');
    if ($chunk === false) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Failed to read chunk']);
        exit;
    }
    $length = strlen($chunk);
    if (isset($_SERVER['CONTENT_LENGTH']) && $length !== (int)$_SERVER['CONTENT_LENGTH']) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Incomplete db chunk body']);
        exit;
    }
    $dest = __DIR__ . DIRECTORY_SEPARATOR . '_hs_import_' . substr(HS_TOKEN, 0, 16) . '.sql.gz';
    $mode = ($offset === 0) ? 'wb' : 'c+b';
    $fh = @fopen($dest, $mode);
    if (!$fh) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Cannot open db chunk destination']);
        exit;
    }
    if ($offset > 0 && $offset > (fstat($fh)['size'] ?? 0)) {
        fclose($fh);
        http_response_code(409);
        echo json_encode(['ok' => false, 'error' => 'DB chunk offset exceeds saved size']);
        exit;
    }
    if ($offset > 0 && fseek($fh, $offset) !== 0) {
        fclose($fh);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Failed to seek db destination']);
        exit;
    }
    $written = @fwrite($fh, $chunk);
    @ftruncate($fh, $offset + $length);
    $closed = fclose($fh);
    $sz = @is_file($dest) ? (int)@filesize($dest) : 0;
    if (!$closed || $written !== $length || $sz !== $offset + $length) {
        http_response_code(500);
        echo json_encode([
            'ok' => false,
            'error' => 'Incomplete db chunk write',
            'written' => $written,
            'size' => $sz,
        ]);
        exit;
    }
    echo json_encode(['ok' => true, 'written' => $written, 'size' => $sz]);
    exit;
}

if ($action === 'db_import_step') {
    header('Content-Type: application/json');
    $t = substr(HS_TOKEN, 0, 16);
    $base = __DIR__ . DIRECTORY_SEPARATOR . '_hs_import_' . $t;
    $lock_path = $base . '.lock';
    $imp_lock = is_link($lock_path) ? false : @fopen($lock_path, 'c');
    if (!$imp_lock || !@flock($imp_lock, LOCK_EX | LOCK_NB, $would_block)) {
        $busy = !empty($would_block);
        http_response_code($busy ? 409 : 500);
        echo json_encode([
            'ok' => false,
            'code' => $busy ? 'archive_busy' : 'import_lock_failed',
            'error' => $busy ? 'The previous import request is still running' : 'Cannot lock import staging',
        ]);
        exit;
    }
    $mysqli = hs_db_connect();
    $mysqli->query('SET FOREIGN_KEY_CHECKS=0');
    $mysqli->query("SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO'");
    $mysqli->query('SET NAMES utf8mb4');

    $gz_path = $base . '.sql.gz';
    $sql_path = $base . '.sql';
    $part_path = $base . '.sql.part';
    $progress_path = $base . '.progress';

    if (isset($_POST['reset']) && $_POST['reset'] === '1') {
        @unlink($sql_path);
        @unlink($part_path);
        @unlink($progress_path);
    }

    if (!is_file($sql_path)) {
        if (!is_file($gz_path)) {
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'Uploaded database dump not found']);
            exit;
        }
        $gz = @gzopen($gz_path, 'rb');
        $out = @fopen($part_path, 'wb');
        if (!$gz || !$out) {
            if ($gz) @gzclose($gz);
            if ($out) @fclose($out);
            @unlink($part_path);
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'Cannot decompress uploaded database dump']);
            exit;
        }
        $decomp_ok = true;
        while (!gzeof($gz)) {
            $buf = @gzread($gz, 1048576);
            if ($buf === false) {
                $decomp_ok = false;
                break;
            }
            if ($buf !== '' && @fwrite($out, $buf) !== strlen($buf)) {
                $decomp_ok = false;
                break;
            }
        }
        $gz_closed = @gzclose($gz);
        $out_closed = @fclose($out);
        if (!$decomp_ok || !$gz_closed || !$out_closed || !@rename($part_path, $sql_path)) {
            @unlink($part_path);
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'Failed to write decompressed database dump']);
            exit;
        }
        @unlink($gz_path);
    }

    $offset = is_file($progress_path) ? (int)@file_get_contents($progress_path) : 0;
    $fh = @fopen($sql_path, 'rb');
    if (!$fh || ($offset > 0 && fseek($fh, $offset) !== 0)) {
        if ($fh) fclose($fh);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Cannot open decompressed database dump']);
        exit;
    }

    $deadline = microtime(true) + 20;
    $stmt = '';
    $eof = false;
    for (;;) {
        if ($stmt === '' && microtime(true) >= $deadline) {
            break;
        }
        $line = fgets($fh);
        if ($line === false) {
            $eof = true;
            break;
        }
        if ($stmt === '') {
            $trimmed = ltrim($line);
            if ($trimmed === '' || strpos($trimmed, '--') === 0) {
                $offset = ftell($fh);
                continue;
            }
        }
        $stmt .= $line;
        if (substr(rtrim($line), -1) !== ';') {
            continue;
        }
        if (!$mysqli->query($stmt)) {
            $err = $mysqli->error . ' near: ' . substr($stmt, 0, 200);
            fclose($fh);
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => $err]);
            exit;
        }
        $stmt = '';
        $offset = ftell($fh);
        @file_put_contents($progress_path, (string)$offset);
    }

    $total = (int)(@filesize($sql_path) ?: 0);
    fclose($fh);
    if ($eof && trim($stmt) !== '') {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Truncated SQL statement at end of dump']);
        exit;
    }
    $done = $eof && trim($stmt) === '';
    if ($done) {
        @unlink($sql_path);
        @unlink($progress_path);
    }
    echo json_encode(['ok' => true, 'offset' => $offset, 'total' => $total, 'done' => $done]);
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
    if (!class_exists('mysqli')) {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'PHP mysqli extension is unavailable']);
        exit;
    }
    mysqli_report(MYSQLI_REPORT_OFF);
    $mysqli = @new mysqli($host, $user, $pass, $db);
    if ($mysqli->connect_errno) {
        http_response_code(500);
        header('Content-Type: application/json');
        $response = ['ok' => false, 'error' => $mysqli->connect_error];
        if (in_array($mysqli->connect_errno, [1044, 1045], true)) $response['code'] = 'db_auth_failed';
        echo json_encode($response);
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
    $path = hs_zip_dir() . DIRECTORY_SEPARATOR . '_hs_dump_' . substr(HS_TOKEN, 0, 16) . '.sql.gz';
    @unlink($path);
    $gz = function_exists('gzopen') ? @gzopen($path, 'wb6') : false;
    if (!$gz) {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Cannot create database dump file']);
        exit;
    }
    $write_gz = function ($data) use ($gz) {
        if ($data === '') return;
        $written = @gzwrite($gz, $data);
        if ($written === false || $written === 0) {
            throw new RuntimeException('Cannot write database dump (disk full?)');
        }
    };
    try {
        $write_gz("SET FOREIGN_KEY_CHECKS=0;\nSET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n\n");
        $res = $mysqli->query('SHOW FULL TABLES WHERE Table_type = "BASE TABLE"');
        $tables = [];
        if ($res) {
            while ($row = $res->fetch_row()) { $tables[] = $row[0]; }
            $res->free();
        }
        foreach ($tables as $tbl) {
            $esc = '`' . str_replace('`', '``', $tbl) . '`';
            $write_gz("DROP TABLE IF EXISTS $esc;\n");
            $cr = $mysqli->query("SHOW CREATE TABLE $esc");
            if ($cr && ($crow = $cr->fetch_row())) {
                $write_gz($crow[1] . ";\n\n");
                $cr->free();
            }
            $rows = $mysqli->query("SELECT * FROM $esc", MYSQLI_USE_RESULT);
            if (!$rows) {
                throw new RuntimeException('Cannot read table ' . $tbl . ': ' . $mysqli->error);
            }
            $buf = '';
            while ($r = $rows->fetch_row()) {
                $vals = [];
                foreach ($r as $v) {
                    if ($v === null) $vals[] = 'NULL';
                    else $vals[] = "'" . $mysqli->real_escape_string($v) . "'";
                }
                $tuple = '(' . implode(',', $vals) . ')';
                if ($buf !== '' && strlen($buf) + 1 + strlen($tuple) > 524288) {
                    $write_gz("INSERT INTO $esc VALUES " . $buf . ";\n");
                    $buf = $tuple;
                } else {
                    $buf = ($buf === '') ? $tuple : ($buf . ',' . $tuple);
                }
            }
            $rows->free();
            if ($mysqli->errno) {
                throw new RuntimeException('Cannot read table ' . $tbl . ': ' . $mysqli->error);
            }
            if ($buf !== '') {
                $write_gz("INSERT INTO $esc VALUES " . $buf . ";\n\n");
            }
        }
        $write_gz("SET FOREIGN_KEY_CHECKS=1;\n");
        if (!@gzclose($gz)) {
            $gz = null;
            throw new RuntimeException('Cannot finish database dump file');
        }
        $gz = null;
    } catch (Throwable $error) {
        if ($gz) @gzclose($gz);
        @unlink($path);
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => $error->getMessage()]);
        exit;
    }
    while (ob_get_level()) { ob_end_clean(); }
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . (int)@filesize($path));
    readfile($path);
    @unlink($path);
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


def render_php_helper(token: str, ttl_seconds: int = 6 * 3600, *, stage_id: str = "") -> str:
    """Render a short-lived, token-guarded PHP helper script."""
    if stage_id and not re.fullmatch(r"[a-f0-9]{32}", stage_id):
        raise ValueError("Invalid archive stage ID.")
    expires = int(time.time()) + ttl_seconds
    return (
        _PHP_HELPER_TEMPLATE
        .replace("__TOKEN__", token)
        .replace("__EXPIRES__", str(expires))
        .replace("__STAGE_ID__", stage_id)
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
        self._stage_id = ""

    def render_script(self) -> str:
        return render_php_helper(self.token, stage_id=self._stage_id)

    def use_zip_checkpoint(self, stage_id: str) -> None:
        self._stage_id = stage_id

    @property
    def target_zip_name(self) -> str:
        return f"_hs_{self.token[:16]}.zip"

    @property
    def source_zip_name(self) -> str:
        return f"_hs_bundle_{self.token[:16]}.zip"

    async def prepare_destination(self) -> dict:
        resp = await self._request("POST", "disk_space")
        return resp.json()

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
        params: Optional[dict] = None,
        data: Optional[dict] = None,
        files: Optional[dict] = None,
        json_body: Optional[dict] = None,
        content: Optional[bytes] = None,
        read_timeout: Optional[float] = None,
    ) -> httpx.Response:
        candidates = self._candidates()
        last_exc: Optional[Exception] = None
        timeout = self._helper_timeout()
        if read_timeout is not None:
            timeout.read = read_timeout
        async with httpx.AsyncClient(
            verify=False, timeout=timeout, transport=self._transport
        ) as client:
            for url, extra_hdrs in candidates:
                headers = {"X-HS-Token": self.token, **extra_hdrs}
                if content is not None:
                    headers["Content-Type"] = "application/octet-stream"
                req_kwargs: dict = {
                    "params": {"action": action, **(params or {})},
                    "headers": headers,
                }
                if data is not None:
                    req_kwargs["data"] = data
                if files is not None:
                    req_kwargs["files"] = files
                if json_body is not None:
                    req_kwargs["json"] = json_body
                if content is not None:
                    req_kwargs["content"] = content
                if url.startswith("https://") and "Host" in extra_hdrs:
                    req_kwargs["extensions"] = {"sni_hostname": self.domain}
                try:
                    resp = await client.request(method, url, **req_kwargs)
                except Exception as exc:
                    last_exc = exc
                    if self._base_url and action in ("zip_create", "zip_extract", "zip_pull"):
                        break
                    continue
                if resp.status_code == 200:
                    self._base_url = url
                    self._base_headers = extra_hdrs
                    return resp
                detail = resp.text[:200]
                if resp.status_code == 403 and (
                    "text/html" in resp.headers.get("content-type", "").lower() or detail.lstrip().startswith("<")
                ):
                    failure = PhpHelperWebServerForbidden(
                        f"The web server on {self.domain} returned HTTP 403 for PHP helper {action}. "
                        "Check the destination web server or security logs for the rejected request."
                    )
                    if self._base_url:
                        raise failure
                    last_exc = failure
                    continue
                error_type = (
                    PhpHelperRetryableError
                    if action in ("zip_create", "zip_extract", "db_upload_chunk", "db_import_step")
                    and resp.status_code in (408, 429, 502, 503, 504)
                    else RuntimeError
                )
                try:
                    j = resp.json()
                    if isinstance(j, dict):
                        detail = str(j.get("error") or detail)
                        if j.get("code") == "target_zip_write_failed":
                            error_type = TargetZipWriteError
                        elif j.get("code") == "source_zip_write_failed":
                            error_type = SourceZipWriteError
                        elif j.get("code") == "archive_busy":
                            error_type = PhpHelperBusyError
                        elif j.get("code") == "db_auth_failed":
                            error_type = DatabaseAuthenticationError
                except Exception:
                    pass
                if error_type is not RuntimeError or self._base_url:
                    exc_obj = error_type(
                        f"PHP helper {action} failed on {self.domain} (HTTP {resp.status_code}): {detail}"
                    )
                    if isinstance(exc_obj, PhpHelperRetryableError):
                        exc_obj.status_code = resp.status_code
                    raise exc_obj
                last_exc = RuntimeError(
                    f"Helper {action} returned HTTP {resp.status_code}: {detail}"
                )
        detail = self._format_last_exc(last_exc)
        if isinstance(last_exc, PhpHelperWebServerForbidden):
            raise last_exc
        error_type = PhpHelperRetryableError if isinstance(last_exc, httpx.TimeoutException) else RuntimeError
        raise error_type(f"Could not reach PHP helper on {self.domain} for {action}: {detail}") from last_exc

    async def ping(self) -> dict:
        resp = await self._request("GET", "ping")
        return resp.json()

    async def zip_inventory(self, *, with_hashes: bool = False) -> dict:
        if with_hashes:
            return (await self._request(
                "POST", "zip_inventory", json_body={"with_hashes": True}, read_timeout=75.0
            )).json()
        return (await self._request("GET", "zip_inventory")).json()

    async def release_source_zip(self, archive: str = "") -> dict:
        payload = {"archive": archive} if archive else None
        return (await self._request("POST", "zip_release", json_body=payload)).json()

    async def publish_zip_batches(self, batches: int | list[int]) -> None:
        payload = {"batch_count": batches} if isinstance(batches, int) else {"batch_ids": batches}
        await self._request("POST", "zip_publish", json_body=payload)

    async def zip_checkpoint_status(self, archive: str = "") -> dict:
        return (await self._request(
            "POST", "zip_checkpoint_status", json_body={"archive": archive}, read_timeout=30.0,
        )).json()

    async def discard_zip_batches(self, batch_ids: list[int]) -> None:
        await self._request("POST", "zip_checkpoint_discard", json_body={"batch_ids": batch_ids})

    async def release_zip_checkpoint(self) -> None:
        await self._request("POST", "zip_checkpoint_release")

    async def create_zip(self, paths: Optional[list[str]] = None) -> dict:
        resp = await self._request(
            "POST", "zip_create", json_body={"paths": paths} if paths is not None else None, read_timeout=75.0
        )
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

    async def verify_zip(self, zip_name: str, *, expected_sha256: str, expected_size: int) -> None:
        resp = await self._request(
            "POST",
            "zip_verify",
            json_body={
                "zip_name": zip_name,
                "expected_sha256": expected_sha256,
                "expected_size": expected_size,
            },
        )
        payload = resp.json()
        if not payload.get("ok"):
            raise RuntimeError(payload.get("error") or "PHP zip_verify failed.")

    async def extract_zip(
        self,
        zip_name: str,
        *,
        start: int = 0,
        limit: int = 0,
        expected_sha256: str = "",
        expected_size: int = 0,
        batch: Optional[int] = None,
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
                **({"batch": batch} if batch is not None else {}),
            },
            read_timeout=60.0 if batch is not None and self._stage_id else None,
        )
        payload = resp.json()
        if not payload.get("ok"):
            raise RuntimeError(payload.get("error") or "PHP zip_extract failed.")
        return {
            "files": int(payload.get("files") or 0),
            "extracted": int(payload.get("extracted") or 0),
            "next_index": int(payload.get("next_index") or 0),
            "partial_bytes": int(payload.get("partial_bytes") or 0),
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
            read_timeout=45.0,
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
                                if resp.status_code != 200:
                                    if resp.status_code == 500:
                                        try:
                                            error_payload = resp.json()
                                        except ValueError:
                                            error_payload = None
                                        if isinstance(error_payload, dict) and error_payload.get("code") == "target_zip_write_failed":
                                            raise TargetZipWriteError(
                                                f"Could not write ZIP on {self.domain} at offset {offset}: "
                                                f"{error_payload.get('error')}"
                                            )
                                    last_exc = RuntimeError(
                                        f"Helper zip_upload_chunk returned HTTP {resp.status_code}: {resp.text[:200]}"
                                    )
                                    continue
                                payload = resp.json()
                                if (
                                    payload.get("ok")
                                    and payload.get("written") == len(chunk)
                                    and payload.get("size") == offset + len(chunk)
                                ):
                                    self._base_url = url
                                    self._base_headers = extra_hdrs
                                    uploaded_chunk = True
                                    break
                                last_exc = RuntimeError(
                                    f"Incomplete zip upload at offset {offset}: expected {len(chunk)} bytes written "
                                    f"and archive size {offset + len(chunk)}, got {payload.get('written')} written "
                                    f"and size {payload.get('size')}"
                                )
                            except TargetZipWriteError:
                                raise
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

    async def _database_request(
        self, action: str, db: str, user: str, password: str, host: str, *, files: Optional[dict] = None,
    ) -> httpx.Response:
        # Find the authenticated helper before posting credentials or running an import.
        if not self._base_url:
            await self.ping()
        return await self._request(
            "POST", action,
            data={"db": db, "user": user, "pass": password, "host": host},
            files=files,
        )

    async def dump_db(self, db: str, user: str, password: str, host: str = "localhost") -> bytes:
        resp = await self._database_request("dump", db, user, password, host)
        raw = resp.content
        data = raw if raw.startswith(b"\x1f\x8b") else gzip.compress(raw)
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gzf:
            if gzf.read(1) == b"":
                raise RuntimeError(f"Source database dump for {db} on {self.domain} was empty.")
        return data

    async def import_db(
        self,
        db: str,
        user: str,
        password: str,
        gz_sql: bytes,
        host: str = "localhost",
        *,
        progress_cb: Optional[Callable[[int, int], None]] = None,
        stop_event: Optional[threading.Event] = None,
        chunk_size: int = 1024 * 1024,
    ) -> dict:
        if not gz_sql:
            raise RuntimeError(f"Cannot import empty SQL dump into {db} on {self.domain}.")
        if not self._base_url:
            await self.ping()

        for offset in range(0, len(gz_sql), chunk_size):
            if stop_event and stop_event.is_set():
                raise InterruptedError("Database import stopped by user.")
            chunk = gz_sql[offset:offset + chunk_size]
            for attempt in range(5):
                try:
                    resp = await self._request(
                        "POST",
                        "db_upload_chunk",
                        params={"offset": str(offset)},
                        content=chunk,
                    )
                    payload = resp.json()
                    if payload.get("size") != offset + len(chunk):
                        raise RuntimeError(
                            f"DB upload chunk at {offset} size mismatch: "
                            f"expected {offset + len(chunk)}, got {payload.get('size')}"
                        )
                    break
                except (PhpHelperRetryableError, PhpHelperWebServerForbidden):
                    if attempt >= 4:
                        raise
                    delay = min(30, 2 ** attempt)
                    if stop_event:
                        await asyncio.to_thread(stop_event.wait, delay)
                    else:
                        await asyncio.sleep(delay)

        reset = True
        offset = 0
        failures = 0
        while True:
            if stop_event and stop_event.is_set():
                raise InterruptedError("Database import stopped by user.")
            try:
                resp = await self._request(
                    "POST",
                    "db_import_step",
                    data={
                        "db": db,
                        "user": user,
                        "pass": password,
                        "host": host,
                        "reset": "1" if reset else "0",
                    },
                    read_timeout=90.0,
                )
            except (PhpHelperRetryableError, PhpHelperWebServerForbidden) as exc:
                failures += 1
                if failures > 8:
                    raise RuntimeError(
                        f"Database import into {db} stalled at byte {offset:,}: {exc}"
                    ) from exc
                reset = False
                delay = min(60, 5 * (2 ** (failures - 1)))
                if stop_event:
                    await asyncio.to_thread(stop_event.wait, delay)
                else:
                    await asyncio.sleep(delay)
                continue

            p = resp.json()
            reset = False
            failures = 0
            cur_offset = int(p.get("offset") or 0)
            total = int(p.get("total") or 0)
            if progress_cb:
                progress_cb(cur_offset, total)
            if p.get("done"):
                return p
            if cur_offset <= offset:
                raise RuntimeError("Database import did not advance.")
            offset = cur_offset

    async def verify_db(self, db: str, user: str, password: str, host: str = "localhost") -> dict:
        resp = await self._database_request("verify_db", db, user, password, host)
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
