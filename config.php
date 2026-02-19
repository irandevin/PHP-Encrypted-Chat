<?php
/**
 * تنظیمات برنامه چت
 */
session_start();
header('X-Robots-Tag: noindex, nofollow, noarchive');

/**
 * مسیر دیتابیس SQLite.
 * دسترسی مستقیم به فایل با .htaccess مسدود شده (با زدن آدرس قابل دانلود نیست).
 * نکته: SQLite در PDO به‌صورت پیش‌فرض پسورد ندارد؛ امنیت با مسدود کردن دسترسی HTTP تأمین می‌شود.
 */
define('DB_PATH', __DIR__ . '/chat.db');
define('MESSAGE_TTL_HOURS', 24);
define('FILE_TTL_HOURS', 24);
define('CODE_MIN_LEN', 6);
define('CODE_MAX_LEN', 16);
/** چند کاراکتر ثابت برای ترکیب با کد اتاق در رمزنگاری (بک و فرانت یکسان) */
define('CHAT_ENCRYPT_SALT', 'CwR0m#X9');
/** هش ثابت برای پیام‌های سیستمی (تغییر تایمر حذف خودکار و غیره) */
define('CHAT_SYSTEM_SENDER_HASH', hash('sha256', 'CHAT_SYSTEM'));

date_default_timezone_set('Asia/Tehran');

function getDb(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO('sqlite:' . DB_PATH);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('PRAGMA foreign_keys = ON');
    }
    return $pdo;
}

function initDb(): void {
    $pdo = getDb();
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_hash TEXT NOT NULL,
            encrypted_content TEXT NOT NULL,
            sender_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    ");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_messages_room ON messages(room_hash)");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at)");
    migrateRoomCodeToHash($pdo);
    migrateReadAt($pdo);
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_hash TEXT NOT NULL,
            sender_hash TEXT NOT NULL,
            filename TEXT NOT NULL,
            mime TEXT,
            size INTEGER NOT NULL,
            encrypted_blob TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    ");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_files_room ON files(room_hash)");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_files_created ON files(created_at)");
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS room_ttl_changes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_hash TEXT NOT NULL,
            effective_from TEXT NOT NULL,
            ttl_seconds INTEGER NOT NULL
        )
    ");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_room_ttl_room ON room_ttl_changes(room_hash)");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_room_ttl_effective ON room_ttl_changes(room_hash, effective_from)");
}

/** افزودن ستون read_at برای تیک خوانده‌شده */
function migrateReadAt(PDO $pdo): void {
    $info = $pdo->query("PRAGMA table_info(messages)")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($info as $col) {
        if ($col['name'] === 'read_at') return;
    }
    $pdo->exec("ALTER TABLE messages ADD COLUMN read_at TEXT");
}

/** اگر جدول قدیمی room_code داشت، به room_hash مهاجرت می‌کنیم */
function migrateRoomCodeToHash(PDO $pdo): void {
    try {
        $info = $pdo->query("PRAGMA table_info(messages)")->fetchAll(PDO::FETCH_ASSOC);
        $hasRoomCode = false;
        $hasRoomHash = false;
        foreach ($info as $col) {
            if ($col['name'] === 'room_code') $hasRoomCode = true;
            if ($col['name'] === 'room_hash') $hasRoomHash = true;
        }
        if (!$hasRoomCode || $hasRoomHash) return;
        $pdo->exec("ALTER TABLE messages ADD COLUMN room_hash TEXT");
        $stmt = $pdo->query("SELECT DISTINCT room_code FROM messages");
        while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
            $hash = hash('sha256', $row['room_code']);
            $pdo->prepare("UPDATE messages SET room_hash = ? WHERE room_code = ?")->execute([$hash, $row['room_code']]);
        }
        $pdo->exec("DROP INDEX IF EXISTS idx_messages_room");
        $pdo->exec("CREATE INDEX IF NOT EXISTS idx_messages_room ON messages(room_hash)");
        $pdo->exec("ALTER TABLE messages DROP COLUMN room_code");
    } catch (Throwable $e) {
        // SQLite قدیمی ممکن است DROP COLUMN نداشته باشد؛ نادیده می‌گیریم
    }
}

function encryptMessage(string $plain, string $roomCode): string {
    $secret = $roomCode . CHAT_ENCRYPT_SALT;
    $key = hash('sha256', $secret, true);
    $iv = substr(hash('sha256', 'iv_' . $secret, true), 0, 16);
    $encrypted = openssl_encrypt($plain, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return base64_encode($encrypted);
}

function decryptMessage(string $encrypted, string $roomCode): string {
    $secret = $roomCode . CHAT_ENCRYPT_SALT;
    $key = hash('sha256', $secret, true);
    $iv = substr(hash('sha256', 'iv_' . $secret, true), 0, 16);
    $decrypted = openssl_decrypt(base64_decode($encrypted), 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return $decrypted !== false ? $decrypted : '';
}

function senderHash(string $cookie): string {
    return hash('sha256', $cookie);
}

/** هش کد اتاق برای ذخیره در دیتابیس — کد واقعی فقط در کوکی کلاینت نگه داشته می‌شود */
function roomHash(string $roomCode): string {
    return hash('sha256', $roomCode);
}

/**
 * آخرین ttl اعمال‌شده برای اتاق (برای پیام‌های جدید).
 * مقدار 0 یعنی «هیچ وقت».
 */
function getRoomCurrentTtl(string $roomHash): int {
    $stmt = getDb()->prepare("SELECT ttl_seconds FROM room_ttl_changes WHERE room_hash = ? ORDER BY effective_from DESC LIMIT 1");
    $stmt->execute([$roomHash]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ? (int) $row['ttl_seconds'] : 604800;
}

/**
 * ثبت تغییر تایمر حذف خودکار برای اتاق و درج پیام سیستمی رمزنگاری‌شده.
 */
function setRoomTtl(string $roomHash, int $ttlSeconds, string $roomCode): void {
    $now = date('Y-m-d H:i:s');
    getDb()->prepare("INSERT INTO room_ttl_changes (room_hash, effective_from, ttl_seconds) VALUES (?, ?, ?)")
        ->execute([$roomHash, $now, $ttlSeconds]);
    $labels = [
        600 => '۱۰ دقیقه',
        1800 => 'نیم ساعت',
        3600 => 'یک ساعت',
        21600 => 'شش ساعت',
        86400 => 'یک روز',
        604800 => 'یک هفته',
        2592000 => 'یک ماه',
        7776000 => 'سه ماه',
        0 => 'هیچ وقت',
    ];
    $label = $labels[$ttlSeconds] ?? (string) $ttlSeconds;
    $text = $ttlSeconds === 0
        ? 'حذف خودکار پیام‌ها غیرفعال شد (هیچ وقت).'
        : 'حذف خودکار پیام‌ها روی «' . $label . '» تنظیم شد.';
    $encrypted = encryptMessage($text, $roomCode);
    getDb()->prepare("INSERT INTO messages (room_hash, encrypted_content, sender_hash, created_at) VALUES (?, ?, ?, ?)")
        ->execute([$roomHash, $encrypted, CHAT_SYSTEM_SENDER_HASH, $now]);
}

function cleanupOldMessages(): void {
    $pdo = getDb();
    $cutoffGlobal = date('Y-m-d H:i:s', strtotime('-' . MESSAGE_TTL_HOURS . ' hours'));
    $stmt = $pdo->query("SELECT id, room_hash, created_at FROM messages");
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $ttlStmt = $pdo->prepare("SELECT effective_from, ttl_seconds FROM room_ttl_changes WHERE room_hash = ? AND effective_from <= ? ORDER BY effective_from DESC LIMIT 1");
    $toDelete = [];
    foreach ($rows as $r) {
        $created = $r['created_at'];
        if ($created >= $cutoffGlobal) {
            $ttlStmt->execute([$r['room_hash'], $created]);
            $ttlRow = $ttlStmt->fetch(PDO::FETCH_ASSOC);
            if ($ttlRow && (int) $ttlRow['ttl_seconds'] > 0) {
                $expireAt = strtotime($created) + (int) $ttlRow['ttl_seconds'];
                if (time() >= $expireAt) {
                    $toDelete[] = (int) $r['id'];
                }
            }
        } else {
            $toDelete[] = (int) $r['id'];
        }
    }
    if (!empty($toDelete)) {
        $placeholders = implode(',', array_fill(0, count($toDelete), '?'));
        $pdo->prepare("DELETE FROM messages WHERE id IN ($placeholders)")->execute($toDelete);
    }
}

function deleteAllRoomMessages(string $roomHash): void {
    getDb()->prepare("DELETE FROM messages WHERE room_hash = ?")->execute([$roomHash]);
    getDb()->prepare("DELETE FROM files WHERE room_hash = ?")->execute([$roomHash]);
}

function cleanupOldFiles(): void {
    $cutoff = date('Y-m-d H:i:s', strtotime('-' . FILE_TTL_HOURS . ' hours'));
    getDb()->prepare("DELETE FROM files WHERE created_at < ?")->execute([$cutoff]);
}

function normalizeCode(string $code): string {
    return strtoupper(trim($code));
}

function isValidCode(string $code): bool {
    $code = normalizeCode($code);
    $len = strlen($code);
    if ($len < CODE_MIN_LEN || $len > CODE_MAX_LEN) return false;
    return (bool) preg_match('/^[A-Z0-9]+$/', $code);
}

/**
 * یک nonce یک‌بار مصرف برای رمزنگاری کد ورود در session ذخیره و به کلاینت برمی‌گرداند (hex).
 * کلاینت با AES-256-CBC و کلید مشتق‌شده از این nonce رمز می‌کند؛ سرور با همان nonce رمزگشایی می‌کند.
 */
function getLoginNonce(): string {
    if (empty($_SESSION['login_nonce'])) {
        $_SESSION['login_nonce'] = random_bytes(32);
    }
    return bin2hex($_SESSION['login_nonce']);
}

/** رمزگشایی کد ورود: payload = base64(iv_16bytes + ciphertext)، کلید = SHA-256(nonce). بعد از استفاده nonce پاک می‌شود. */
function decryptCodeFromClient(string $encryptedBase64): string {
    $nonceBin = $_SESSION['login_nonce'] ?? null;
    if ($nonceBin === null || strlen($nonceBin) !== 32) return '';
    $raw = base64_decode($encryptedBase64, true);
    if ($raw === false || strlen($raw) < 17) return '';
    $key = hash('sha256', $nonceBin, true);
    $iv = substr($raw, 0, 16);
    $ciphertext = substr($raw, 16);
    $decrypted = @openssl_decrypt($ciphertext, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    unset($_SESSION['login_nonce']);
    return $decrypted !== false ? $decrypted : '';
}

/** محدودیت ارسال: حداکثر ۳۰ پیام در دقیقه برای هر کاربر */
function checkSendRateLimit(): bool {
    $key = 'send_count';
    $window = 'send_window';
    $maxPerMinute = 30;
    $now = time();
    if (empty($_SESSION[$window]) || ($now - $_SESSION[$window]) > 60) {
        $_SESSION[$window] = $now;
        $_SESSION[$key] = 0;
    }
    $_SESSION[$key] = ($_SESSION[$key] ?? 0) + 1;
    return $_SESSION[$key] <= $maxPerMinute;
}
