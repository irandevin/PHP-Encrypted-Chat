<?php
require_once __DIR__ . '/config.php';
initDb();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: strict-origin-when-cross-origin');

$roomCode = isset($_COOKIE['chat_room']) ? normalizeCode($_COOKIE['chat_room']) : null;
if (!$roomCode || !isValidCode($roomCode)) {
    header('Location: index.php');
    exit;
}
$roomHash = roomHash($roomCode);

$myCookie = $_COOKIE['chat_sid'] ?? '';
if (empty($myCookie)) {
    $myCookie = bin2hex(random_bytes(16));
    setcookie('chat_sid', $myCookie, time() + 60 * 60 * 24 * 365, '/', '', false, true);
}
$myHash = senderHash($myCookie);

cleanupOldMessages();
cleanupOldFiles();

$action = $_GET['action'] ?? $_POST['action'] ?? '';

if ($action === 'messages') {
    header('Content-Type: application/json; charset=utf-8');
    $sendPlain = isset($_GET['plain']) && $_GET['plain'] === '1';
    // وقتی من لیست پیام‌ها را می‌گیرم، پیام‌های طرف مقابل را «خوانده‌شده» علامت بزن
    $markRead = getDb()->prepare("UPDATE messages SET read_at = ? WHERE room_hash = ? AND sender_hash != ? AND read_at IS NULL");
    $markRead->execute([date('Y-m-d H:i:s'), $roomHash, $myHash]);
    $stmt = getDb()->prepare("SELECT id, encrypted_content, sender_hash, created_at, read_at FROM messages WHERE room_hash = ? ORDER BY id ASC");
    $stmt->execute([$roomHash]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $list = [];
    foreach ($rows as $r) {
        $plain = decryptMessage($r['encrypted_content'], $roomCode);
        $isSystem = ($r['sender_hash'] === CHAT_SYSTEM_SENDER_HASH);
        $item = [
            'id' => (int) $r['id'],
            'is_mine' => $r['sender_hash'] === $myHash,
            'is_system' => $isSystem,
            'time' => $r['created_at'],
            'read_at' => $r['read_at'] ?? null,
        ];
        if ($sendPlain) {
            $item['text'] = $plain;
        } else {
            $item['payload'] = encryptMessage($plain, $roomCode);
        }
        $list[] = $item;
    }
    echo json_encode(['messages' => $list], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'list_files') {
    header('Content-Type: application/json; charset=utf-8');
    $stmt = getDb()->prepare("SELECT id, sender_hash, filename, mime, size, created_at FROM files WHERE room_hash = ? ORDER BY id ASC");
    $stmt->execute([$roomHash]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $list = [];
    foreach ($rows as $r) {
        $storedName = $r['filename'];
        $name = decryptMessage($storedName, $roomCode);
        if ($name === '') {
            $name = $storedName;
        }
        $list[] = [
            'id' => (int) $r['id'],
            'is_mine' => $r['sender_hash'] === $myHash,
            'filename' => $name,
            'mime' => $r['mime'] ?? '',
            'size' => (int) $r['size'],
            'time' => $r['created_at'],
        ];
    }
    echo json_encode(['files' => $list], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'send' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    if (!checkSendRateLimit()) {
        echo json_encode(['ok' => false, 'error' => 'تعداد ارسال زیاد است. کمی صبر کنید.']);
        exit;
    }
    $payload = trim((string) ($_POST['payload'] ?? ''));
    $plainText = trim((string) ($_POST['text'] ?? ''));
    $text = '';
    if ($payload !== '') {
        if (strlen($payload) > 10000) {
            echo json_encode(['ok' => false, 'error' => 'حجم داده بیش از حد']);
            exit;
        }
        if (preg_match('/^[A-Za-z0-9+\/=]+=*$/', $payload) && strlen($payload) % 4 === 0) {
            $text = decryptMessage($payload, $roomCode);
        }
    }
    if ($text === '' && $plainText !== '') {
        $text = $plainText;
    }
    if ($text === '') {
        echo json_encode(['ok' => false, 'error' => $payload !== '' ? 'رمزگشایی ناموفق یا فرمت نامعتبر' : 'داده خالی']);
        exit;
    }
    $text = trim($text);
    if ($text === '') {
        echo json_encode(['ok' => false, 'error' => 'متن خالی']);
        exit;
    }
    if (mb_strlen($text) > 2000) {
        echo json_encode(['ok' => false, 'error' => 'متن طولانی']);
        exit;
    }
    $encrypted = encryptMessage($text, $roomCode);
    $now = date('Y-m-d H:i:s');
    $stmt = getDb()->prepare("INSERT INTO messages (room_hash, encrypted_content, sender_hash, created_at) VALUES (?, ?, ?, ?)");
    $stmt->execute([$roomHash, $encrypted, $myHash, $now]);
    echo json_encode(['ok' => true, 'id' => (int) getDb()->lastInsertId(), 'time' => $now], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'upload_file' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    if (!checkSendRateLimit()) {
        echo json_encode(['ok' => false, 'error' => 'تعداد ارسال زیاد است. کمی صبر کنید.']);
        exit;
    }
    $payload = trim((string) ($_POST['file_payload'] ?? ''));
    $filename = trim((string) ($_POST['filename'] ?? ''));
    $mime = trim((string) ($_POST['mime'] ?? ''));
    $size = isset($_POST['size']) ? (int) $_POST['size'] : 0;

    if ($filename === '' || $payload === '' || $size <= 0) {
        echo json_encode(['ok' => false, 'error' => 'اطلاعات فایل ناقص است.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // فقط فرمت‌های متداول و امن (تصویری، صوتی، ویدیویی، متنی و فشرده)
    $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
    $allowedExts = [
        // تصویری
        'jpg','jpeg','png','gif','webp','bmp',
        // صوتی
        'mp3','wav','ogg','m4a','aac',
        // ویدیویی
        'mp4','webm','mov','mkv',
        // متنی و اسناد رایج
        'txt','pdf','doc','docx','ppt','pptx','xls','xlsx',
        // کد و پیکربندی ساده (در صورت نیاز می‌توان حذف کرد)
        'csv','md','json',
        // آرشیو فشرده متداول
        'zip','rar','7z','tar','gz',
    ];
    if ($ext === '' || !in_array($ext, $allowedExts, true)) {
        echo json_encode(['ok' => false, 'error' => 'این نوع فایل مجاز نیست. فقط فرمت‌های رایج تصویری، صوتی، ویدیویی، متنی و فشرده قابل ارسال هستند.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // حداکثر ۵ مگابایت برای هر فایل
    $maxSize = 5 * 1024 * 1024;
    if ($size > $maxSize) {
        echo json_encode(['ok' => false, 'error' => 'حجم فایل بیش از حد مجاز است (حداکثر ۵ مگابایت).'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // بررسی اولیه فرمت base64 برای جلوگیری از ورودی مخرب
    if (!preg_match('/^[A-Za-z0-9+\/=]+=*$/', $payload) || (strlen($payload) % 4 !== 0)) {
        echo json_encode(['ok' => false, 'error' => 'فرمت داده فایل نامعتبر است.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    $now = date('Y-m-d H:i:s');
    // نام فایل را هم مثل پیام‌ها در سرور با کلید اتاق رمز می‌کنیم
    $encFilename = encryptMessage($filename, $roomCode);
    $stmt = getDb()->prepare("INSERT INTO files (room_hash, sender_hash, filename, mime, size, encrypted_blob, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
    $stmt->execute([$roomHash, $myHash, $encFilename, $mime, $size, $payload, $now]);

    echo json_encode([
        'ok' => true,
        'id' => (int) getDb()->lastInsertId(),
        'time' => $now,
        'filename' => $filename,
        'size' => $size,
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'get_room_ttl') {
    header('Content-Type: application/json; charset=utf-8');
    $ttl = getRoomCurrentTtl($roomHash);
    echo json_encode(['ttl_seconds' => $ttl], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'set_room_ttl' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    $ttlSeconds = isset($_POST['ttl_seconds']) ? (int) $_POST['ttl_seconds'] : -1;
    $allowed = [600, 1800, 3600, 21600, 86400, 604800];
    if (!in_array($ttlSeconds, $allowed, true)) {
        echo json_encode(['ok' => false, 'error' => 'مقدار تایمر نامعتبر است.'], JSON_UNESCAPED_UNICODE);
        exit;
    }
    setRoomTtl($roomHash, $ttlSeconds, $roomCode);
    echo json_encode(['ok' => true, 'ttl_seconds' => $ttlSeconds], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'delete_all_messages' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    deleteAllRoomMessages($roomHash);
    echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'delete' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    $id = isset($_POST['id']) ? (int) $_POST['id'] : 0;
    if ($id <= 0) {
        echo json_encode(['ok' => false, 'error' => 'شناسه پیام نامعتبر است.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // در این حالت هر کاربری در اتاق می‌تواند هر پیام این اتاق را حذف کند
    $del = getDb()->prepare("DELETE FROM messages WHERE id = ? AND room_hash = ?");
    $del->execute([$id, $roomHash]);

    echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'delete_file' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    $id = isset($_POST['id']) ? (int) $_POST['id'] : 0;
    if ($id <= 0) {
        echo json_encode(['ok' => false, 'error' => 'شناسه فایل نامعتبر است.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // امکان حذف برای هر کاربر حاضر در اتاق
    $del = getDb()->prepare("DELETE FROM files WHERE id = ? AND room_hash = ?");
    $del->execute([$id, $roomHash]);

    echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($action === 'get_file' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    header('Content-Type: application/json; charset=utf-8');
    $id = isset($_GET['id']) ? (int) $_GET['id'] : 0;
    if ($id <= 0) {
        echo json_encode(['ok' => false, 'error' => 'شناسه فایل نامعتبر است.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    $stmt = getDb()->prepare("SELECT id, filename, mime, size, encrypted_blob, sender_hash, created_at FROM files WHERE id = ? AND room_hash = ? LIMIT 1");
    $stmt->execute([$id, $roomHash]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        echo json_encode(['ok' => false, 'error' => 'فایل پیدا نشد.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    $storedName = $row['filename'];
    $name = decryptMessage($storedName, $roomCode);
    if ($name === '') {
        $name = $storedName;
    }

    echo json_encode([
        'ok' => true,
        'id' => (int) $row['id'],
        'filename' => $name,
        'mime' => $row['mime'] ?? '',
        'size' => (int) $row['size'],
        'time' => $row['created_at'],
        'payload' => $row['encrypted_blob'],
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

$roomCodeDisplay = htmlspecialchars($roomCode);
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover">
    <meta name="theme-color" content="#0f172a">
    <meta name="robots" content="noindex, nofollow, noarchive">
    <title>گفتگو</title>
    <link rel="stylesheet" href="style.css?v=2">
</head>
<body class="page-chat">
    <header class="chat-header">
        <a href="index.php?logout=1" class="back-link" aria-label="خروج">خروج</a>
        <span class="room-code"><?= $roomCodeDisplay ?></span>
        <div class="header-actions">
            <div class="timer-wrap">
                <button type="button" id="timerBtn" class="timer-btn" aria-label="حذف خودکار پیام‌ها" title="حذف خودکار پیام‌ها">⏱</button>
                <div id="timerDropdown" class="timer-dropdown" hidden>
                    <p class="timer-dropdown-title">پس از چه زمانی پیام‌ها خودکار پاک شوند؟</p>
                    <button type="button" class="timer-opt" data-ttl="600">۱۰ دقیقه</button>
                    <button type="button" class="timer-opt" data-ttl="1800">نیم ساعت</button>
                    <button type="button" class="timer-opt" data-ttl="3600">یک ساعت</button>
                    <button type="button" class="timer-opt" data-ttl="21600">شش ساعت</button>
                    <button type="button" class="timer-opt" data-ttl="86400">یک روز</button>
                    <button type="button" class="timer-opt" data-ttl="604800">یک هفته</button>
                    <hr class="timer-dropdown-hr">
                    <button type="button" id="deleteAllBtn" class="timer-opt timer-delete-all">حذف همه پیام‌های اتاق</button>
                </div>
            </div>
        </div>
    </header>
    <div id="cryptoNotice" class="crypto-notice" role="status" aria-live="polite" style="display:none;"></div>
    <main class="chat-main">
        <div class="messages" id="messages"></div>
        <form class="chat-form" id="chatForm">
            <button type="button" id="fileBtn" class="file-btn" aria-label="ارسال فایل">📎</button>
            <input type="file" id="fileInput" class="file-input" hidden>
            <textarea id="input" placeholder="پیام ... " maxlength="2000" autocomplete="off" rows="1"></textarea>
            <button type="submit" id="sendBtn">ارسال</button>
        </form>
    </main>
    <script>
        const roomCode = <?= json_encode($roomCode) ?>;
        const ENCRYPT_SALT = <?= json_encode(CHAT_ENCRYPT_SALT) ?>;
        const messagesEl = document.getElementById('messages');
        const form = document.getElementById('chatForm');
        const input = document.getElementById('input');
        const sendBtn = document.getElementById('sendBtn');
        const fileInput = document.getElementById('fileInput');
        const fileBtn = document.getElementById('fileBtn');
        const hasCrypto = typeof crypto !== 'undefined' && crypto.subtle;
        const MAX_FILE_SIZE = 5 * 1024 * 1024; // ۵ مگابایت

        const TE = new TextEncoder();
        const TD = new TextDecoder('utf-8');

        async function sha256Bytes(data) {
            const buf = await crypto.subtle.digest('SHA-256', data);
            return new Uint8Array(buf);
        }

        async function deriveKeyAndIV() {
            const secret = roomCode + ENCRYPT_SALT;
            const keyBytes = await sha256Bytes(TE.encode(secret));
            const ivBytes = (await sha256Bytes(TE.encode('iv_' + secret))).slice(0, 16);
            const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']);
            return { key, iv: ivBytes };
        }

        let keyCache = null;
        async function getKeyIV() {
            if (!hasCrypto) return null;
            if (!keyCache) keyCache = await deriveKeyAndIV();
            return keyCache;
        }

        function base64Encode(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
            return btoa(binary);
        }

        function base64Decode(str) {
            const binary = atob(str);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
            return bytes.buffer;
        }

        async function encryptClient(plaintext) {
            if (!hasCrypto) throw new Error('no-crypto');
            const { key, iv } = await getKeyIV();
            const data = TE.encode(plaintext);
            const cipher = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, data);
            return base64Encode(cipher);
        }

        async function encryptBytesClient(buffer) {
            if (!hasCrypto) throw new Error('no-crypto');
            const { key, iv } = await getKeyIV();
            const cipher = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, buffer);
            return base64Encode(cipher);
        }

        async function decryptClient(base64Payload) {
            if (!hasCrypto) return '';
            try {
                const { key, iv } = await getKeyIV();
                const raw = base64Decode(base64Payload);
                const dec = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, key, raw);
                return TD.decode(dec);
            } catch (e) {
                return '';
            }
        }

        function formatTime(iso) {
            const d = new Date(iso);
            return d.toLocaleTimeString('fa-IR', { hour: '2-digit', minute: '2-digit' });
        }

        function escapeHtml(s) {
            const div = document.createElement('div');
            div.textContent = s;
            return div.innerHTML;
        }

        function formatFileSize(bytes) {
            if (!bytes || bytes <= 0) return '';
            const units = ['بایت', 'کیلوبایت', 'مگابایت'];
            let size = bytes;
            let idx = 0;
            while (size >= 1024 && idx < units.length - 1) {
                size /= 1024;
                idx++;
            }
            return size.toFixed(idx === 0 ? 0 : 1) + ' ' + units[idx];
        }

        async function renderAll(messages, files) {
            const combined = [
                ...messages.map((m) => ({ kind: 'message', ...m })),
                ...files.map((f) => ({ kind: 'file', ...f })),
            ];
            combined.sort((a, b) => {
                const ta = new Date(a.time).getTime();
                const tb = new Date(b.time).getTime();
                return ta - tb;
            });

            const items = await Promise.all(combined.map(async (item) => {
                if (item.kind === 'message') {
                    const text = item.payload ? (await decryptClient(item.payload)) : (item.text || '');
                    if (item.is_system) {
                        const sysDeleteBtn = `<button class="msg-delete" type="button" data-kind="message" data-id="${item.id}" aria-label="حذف پیام">×</button>`;
                        return `<div class="msg msg-system" data-kind="message" data-id="${item.id}">
                            <div class="msg-system-inner">
                                <span class="msg-system-text">${escapeHtml(text)}</span>
                                <span class="msg-system-meta"><span class="msg-system-time">${formatTime(item.time)}</span>${sysDeleteBtn}</span>
                            </div>
                        </div>`;
                    }
                    const side = item.is_mine ? 'mine' : 'theirs';
                    let statusHtml = '';
                    if (item.is_mine) {
                        const read = item.read_at ? true : false;
                        statusHtml = `<span class="msg-status msg-status-${read ? 'read' : 'sent'}" title="${read ? 'خوانده شده' : 'ارسال شده'}" aria-label="${read ? 'خوانده شده' : 'ارسال شده'}">${read ? '✓✓' : '✓'}</span>`;
                    }
                    const copyBtn = `<button class="msg-copy" type="button" data-kind="message" data-id="${item.id}" aria-label="کپی پیام">📋</button>`;
                    const deleteBtn = `<button class="msg-delete" type="button" data-kind="message" data-id="${item.id}" aria-label="حذف پیام">×</button>`;
                    return `<div class="msg msg-${side}" data-kind="message" data-id="${item.id}">
                        <div class="msg-bubble">
                            <span class="msg-text">${escapeHtml(text)}</span>
                            <span class="msg-meta">${formatTime(item.time)}${statusHtml}${copyBtn}${deleteBtn}</span>
                        </div>
                    </div>`;
                } else {
                    const side = item.is_mine ? 'mine' : 'theirs';
                    const deleteBtn = `<button class="msg-delete" type="button" data-kind="file" data-id="${item.id}" aria-label="حذف فایل">×</button>`;
                    return `<div class="msg msg-${side}" data-kind="file" data-id="${item.id}">
                        <div class="msg-bubble msg-file-bubble" data-file-id="${item.id}">
                            <span class="msg-text msg-file-text">
                                <span class="msg-file-icon" aria-hidden="true"></span>
                                <span class="msg-file-name">${escapeHtml(item.filename)}</span>
                                <span class="msg-file-size">${formatFileSize(item.size)}</span>
                            </span>
                            <span class="msg-meta">${formatTime(item.time)}${deleteBtn}</span>
                        </div>
                    </div>`;
                }
            }));
            const wasAtBottom = messagesEl.scrollHeight === 0 || (messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight) < 100;
            messagesEl.innerHTML = items.join('');
            if (wasAtBottom) {
                messagesEl.scrollTop = messagesEl.scrollHeight;
            }
        }

        async function deleteMessage(id) {
            if (!id) return;
            if (!confirm('آیا از حذف این پیام مطمئن هستید؟')) return;
            try {
                const fd = new FormData();
                fd.append('action', 'delete');
                fd.append('id', String(id));
                const res = await fetch('panel.php', { method: 'POST', body: fd });
                const contentType = res.headers.get('Content-Type') || '';
                let data = {};
                if (contentType.indexOf('application/json') !== -1) {
                    try { data = await res.json(); } catch (_) { data = {}; }
                }
                if (data.ok) {
                    const msgEl = messagesEl.querySelector(`.msg[data-id="${id}"]`);
                    if (msgEl && msgEl.parentNode) {
                        msgEl.parentNode.removeChild(msgEl);
                    } else {
                        await refreshAll();
                    }
                } else if (data.error) {
                    alert(data.error);
                } else if (!res.ok) {
                    alert('خطا در حذف پیام (کد ' + res.status + ')');
                }
            } catch (e) {
                console.error(e);
                alert('خطا در حذف پیام.');
            }
        }

        async function deleteFile(id) {
            if (!id) return;
            if (!confirm('آیا از حذف این فایل مطمئن هستید؟')) return;
            try {
                const fd = new FormData();
                fd.append('action', 'delete_file');
                fd.append('id', String(id));
                const res = await fetch('panel.php', { method: 'POST', body: fd });
                const contentType = res.headers.get('Content-Type') || '';
                let data = {};
                if (contentType.indexOf('application/json') !== -1) {
                    try { data = await res.json(); } catch (_) { data = {}; }
                }
                if (data.ok) {
                    await refreshAll();
                } else if (data.error) {
                    alert(data.error);
                } else if (!res.ok) {
                    alert('خطا در حذف فایل (کد ' + res.status + ')');
                }
            } catch (e) {
                console.error(e);
                alert('خطا در حذف فایل.');
            }
        }

        async function refreshAll() {
            try {
                const url = 'panel.php?action=messages' + (hasCrypto ? '' : '&plain=1');
                const [msgRes, fileRes] = await Promise.all([
                    fetch(url),
                    fetch('panel.php?action=list_files'),
                ]);
                const msgData = await msgRes.json();
                const fileData = await fileRes.json();
                await renderAll(msgData.messages || [], fileData.files || []);
            } catch (e) {}
        }

        let currentTtlSeconds = 0;
        async function loadRoomTtl() {
            try {
                const r = await fetch('panel.php?action=get_room_ttl');
                const data = await r.json();
                currentTtlSeconds = data.ttl_seconds || 0;
                document.querySelectorAll('.timer-opt[data-ttl]').forEach(function(btn) {
                    const ttl = parseInt(btn.getAttribute('data-ttl'), 10);
                    btn.classList.toggle('active', ttl === currentTtlSeconds);
                });
            } catch (e) {}
        }

        const timerBtn = document.getElementById('timerBtn');
        const timerDropdown = document.getElementById('timerDropdown');
        const deleteAllBtn = document.getElementById('deleteAllBtn');
        if (timerBtn && timerDropdown) {
            timerBtn.addEventListener('click', function(e) {
                e.stopPropagation();
                const open = !timerDropdown.hidden;
                timerDropdown.hidden = open;
            });
            document.addEventListener('click', function() {
                timerDropdown.hidden = true;
            });
            timerDropdown.addEventListener('click', function(e) { e.stopPropagation(); });
            document.querySelectorAll('.timer-opt[data-ttl]').forEach(function(btn) {
                btn.addEventListener('click', async function() {
                    const ttl = parseInt(btn.getAttribute('data-ttl'), 10);
                    try {
                        const fd = new FormData();
                        fd.append('action', 'set_room_ttl');
                        fd.append('ttl_seconds', String(ttl));
                        const res = await fetch('panel.php', { method: 'POST', body: fd });
                        const data = await res.json().catch(function() { return {}; });
                        if (data.ok) {
                            currentTtlSeconds = ttl;
                            document.querySelectorAll('.timer-opt[data-ttl]').forEach(function(b) {
                                b.classList.toggle('active', parseInt(b.getAttribute('data-ttl'), 10) === ttl);
                            });
                            timerDropdown.hidden = true;
                            await refreshAll();
                        } else if (data.error) alert(data.error);
                    } catch (err) {
                        console.error(err);
                        alert('خطا در تنظیم حذف خودکار.');
                    }
                });
            });
        }
        if (deleteAllBtn) {
            deleteAllBtn.addEventListener('click', async function() {
                if (!confirm('آیا از حذف همه پیام‌ها و فایل‌های این اتاق مطمئن هستید؟ این عمل قابل بازگشت نیست.')) return;
                try {
                    const fd = new FormData();
                    fd.append('action', 'delete_all_messages');
                    const res = await fetch('panel.php', { method: 'POST', body: fd });
                    const data = await res.json().catch(function() { return {}; });
                    if (data.ok) {
                        if (timerDropdown) timerDropdown.hidden = true;
                        await refreshAll();
                    } else if (data.error) alert(data.error);
                } catch (err) {
                    console.error(err);
                    alert('خطا در حذف پیام‌ها.');
                }
            });
        }

        async function copyMessageText(el) {
            const bubble = el.closest('.msg-bubble');
            if (!bubble) return;
            const textEl = bubble.querySelector('.msg-text');
            const text = textEl ? textEl.textContent || '' : '';
            if (!text) return;
            try {
                await navigator.clipboard.writeText(text);
                const btn = el.closest('.msg-copy');
                if (btn) {
                    const orig = btn.textContent;
                    btn.textContent = '✓';
                    setTimeout(function() { btn.textContent = orig; }, 1200);
                }
            } catch (err) {
                console.error(err);
                alert('کپی در کلیپبورد انجام نشد.');
            }
        }

        messagesEl.addEventListener('click', function(e) {
            const target = e.target;
            if (!(target instanceof HTMLElement)) return;
            const copyBtn = target.closest('.msg-copy');
            if (copyBtn) {
                copyMessageText(copyBtn);
                return;
            }
            const btn = target.closest('.msg-delete');
            if (btn) {
                const idAttr = btn.getAttribute('data-id');
                const kind = btn.getAttribute('data-kind') || 'message';
                const id = idAttr ? parseInt(idAttr, 10) : NaN;
                if (!isNaN(id)) {
                    if (kind === 'file') {
                        deleteFile(id);
                    } else {
                        deleteMessage(id);
                    }
                }
                return;
            }

            const fileBubble = target.closest('.msg-file-bubble');
            if (fileBubble) {
                const idAttr = fileBubble.getAttribute('data-file-id');
                const id = idAttr ? parseInt(idAttr, 10) : NaN;
                if (!isNaN(id)) {
                    downloadFile(id);
                }
            }
        });

        input.addEventListener('keydown', function(e) {
            if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                form.requestSubmit();
            }
        });

        form.addEventListener('submit', async function(e) {
            e.preventDefault();
            const text = input.value.trim();
            if (!text) return;
            sendBtn.disabled = true;
            try {
                const fd = new FormData();
                fd.append('action', 'send');
                if (hasCrypto) {
                    const payload = await encryptClient(text);
                    fd.append('payload', payload);
                } else {
                    fd.append('text', text);
                }
                const res = await fetch('panel.php', { method: 'POST', body: fd });
                const contentType = res.headers.get('Content-Type') || '';
                let data = {};
                if (contentType.indexOf('application/json') !== -1) {
                    try { data = await res.json(); } catch (_) { data = {}; }
                }
                if (data.ok) {
                    input.value = '';
                    await refreshAll();
                } else if (data.error) {
                    alert(data.error);
                } else if (!res.ok) {
                    alert('خطا در ارسال (کد ' + res.status + ')');
                }
            } catch (err) {
                console.error(err);
                alert(hasCrypto ? 'خطا در ارسال. اتصال اینترنت را بررسی کنید.' : 'خطا در ارسال.');
            } finally {
                sendBtn.disabled = false;
            }
        });

        const ALLOWED_EXTS = [
            // تصویری
            'jpg','jpeg','png','gif','webp','bmp',
            // صوتی
            'mp3','wav','ogg','m4a','aac',
            // ویدیویی
            'mp4','webm','mov','mkv',
            // متنی و اسناد رایج
            'txt','pdf','doc','docx','ppt','pptx','xls','xlsx',
            // کد و پیکربندی ساده
            'csv','md','json',
            // آرشیو فشرده
            'zip','rar','7z','tar','gz',
        ];

        function getExt(name) {
            const idx = name.lastIndexOf('.');
            if (idx === -1) return '';
            return name.slice(idx + 1).toLowerCase();
        }

        async function handleFileSelected(file) {
            if (!file) return;
            if (!hasCrypto) {
                alert('مرورگر شما از رمزنگاری برای فایل پشتیبانی نمی‌کند.');
                return;
            }
            if (file.size > MAX_FILE_SIZE) {
                alert('حجم فایل بیش از حد مجاز است (حداکثر ۵ مگابایت).');
                return;
            }
            const ext = getExt(file.name);
            if (!ext || !ALLOWED_EXTS.includes(ext)) {
                alert('این نوع فایل مجاز نیست. فقط فرمت‌های رایج تصویری، صوتی، ویدیویی، متنی و فشرده قابل ارسال هستند.');
                return;
            }
            try {
                const buffer = await file.arrayBuffer();
                const payload = await encryptBytesClient(buffer);
                const fd = new FormData();
                fd.append('action', 'upload_file');
                fd.append('file_payload', payload);
                fd.append('filename', file.name);
                fd.append('mime', file.type || '');
                fd.append('size', String(file.size));
                const res = await fetch('panel.php', { method: 'POST', body: fd });
                const contentType = res.headers.get('Content-Type') || '';
                let data = {};
                if (contentType.indexOf('application/json') !== -1) {
                    try { data = await res.json(); } catch (_) { data = {}; }
                }
                if (data.ok) {
                    if (fileInput) fileInput.value = '';
                    await refreshAll();
                } else if (data.error) {
                    alert(data.error);
                } else if (!res.ok) {
                    alert('خطا در ارسال فایل (کد ' + res.status + ')');
                }
            } catch (e) {
                console.error(e);
                alert('خطا در رمزنگاری یا ارسال فایل.');
            }
        }

        async function downloadFile(id) {
            if (!hasCrypto) {
                alert('مرورگر شما از رمزگشایی فایل پشتیبانی نمی‌کند.');
                return;
            }
            try {
                const r = await fetch('panel.php?action=get_file&id=' + encodeURIComponent(String(id)));
                const data = await r.json();
                if (!data.ok || !data.payload) {
                    alert(data.error || 'خطا در دریافت فایل.');
                    return;
                }
                const { key, iv } = await getKeyIV();
                const raw = base64Decode(data.payload);
                const dec = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, key, raw);
                const blob = new Blob([dec], { type: data.mime || 'application/octet-stream' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = data.filename || 'file';
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
            } catch (e) {
                console.error(e);
                alert('خطا در دریافت یا رمزگشایی فایل.');
            }
        }

        if (fileBtn && fileInput) {
            fileBtn.addEventListener('click', function () {
                fileInput.click();
            });
            fileInput.addEventListener('change', function () {
                const file = fileInput.files && fileInput.files[0];
                if (file) {
                    handleFileSelected(file);
                }
            });
        }

        if (!hasCrypto) {
            const notice = document.getElementById('cryptoNotice');
            if (notice) {
                notice.textContent = 'اتصال رمزنگاری نشده است. برای رمزنگاری، سایت را با HTTPS یا از آدرس localhost باز کنید.';
                notice.style.display = 'block';
            }
        }

        refreshAll();
        loadRoomTtl();
        setInterval(refreshAll, 3000);
    </script>
</body>
</html>
