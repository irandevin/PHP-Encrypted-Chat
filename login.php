<?php
require_once __DIR__ . '/config.php';
initDb();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code = '';
    if (!empty($_POST['code_enc'])) {
        $code = decryptCodeFromClient(trim($_POST['code_enc']));
    }
    $code = normalizeCode($code);
    if (!isValidCode($code)) {
        $error = 'شناسه باید ۶ تا ۱۶ کاراکتر و فقط حروف انگلیسی بزرگ و اعداد باشد.';
    } else {
        setcookie('chat_room', $code, time() + 60 * 60 * 24 * 365, '/', '', false, true);
        if (empty($_COOKIE['chat_sid'])) {
            $sid = bin2hex(random_bytes(16));
            setcookie('chat_sid', $sid, time() + 60 * 60 * 24 * 365, '/', '', false, true);
            $_COOKIE['chat_sid'] = $sid;
        }
        header('Location: panel.php');
        exit;
    }
}

if (!empty($_COOKIE['chat_room']) && isValidCode($_COOKIE['chat_room'])) {
    header('Location: panel.php');
    exit;
}
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover">
    <meta name="theme-color" content="#0f172a">
    <meta name="robots" content="noindex, nofollow, noarchive">
    <title>ورود به پنل</title>
    <?php $base = rtrim(dirname($_SERVER['SCRIPT_NAME'] ?? ''), '/'); ?>
    <link rel="stylesheet" href="<?= htmlspecialchars($base ? $base . '/' : '/') ?>style.css">
</head>
<body class="page-login">
    <div class="login-card">
        <div class="login-icon" aria-hidden="true"></div>
        <h1>ورود به پنل</h1>
        <p>شناسه دسترسی را وارد کنید (۶ تا ۱۶ کاراکتر، حروف انگلیسی بزرگ و اعداد)</p>
        <form method="post" action="" class="login-form" autocomplete="off" id="loginForm">
            <input type="hidden" name="code_enc" id="code_enc" value="">
            <div class="code-input-wrap">
                <input type="text" id="code" maxlength="16" placeholder="شناسه دسترسی" required
                       pattern="[A-Za-z0-9]{6,16}" inputmode="text" autocomplete="off"
                       class="<?= $error ? 'input-error' : '' ?>">
                <button type="button" id="btnRandom" class="btn-random" title="تولید کد تصادفی" aria-label="تولید کد تصادفی">
                    <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 3h5v5"/><path d="M4 20L21 3"/><path d="M21 16v5h-5"/><path d="M15 15l6 6"/><path d="M4 4l5 5"/></svg>
                </button>
            </div>
            <?php if ($error): ?>
                <p class="form-error"><?= htmlspecialchars($error) ?></p>
            <?php endif; ?>
            <button type="submit" id="btnSubmit">ورود</button>
        </form>
    </div>
    <script>
        (function() {
            var nonceHex = <?= json_encode(getLoginNonce()) ?>;
            var codeInput = document.getElementById('code');
            var codeEncInput = document.getElementById('code_enc');
            var form = document.getElementById('loginForm');

            codeInput.addEventListener('input', function() {
                this.value = this.value.toUpperCase().replace(/[^A-Z0-9]/g, '');
            });

            document.getElementById('btnRandom').addEventListener('click', function() {
                var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
                var len = 6 + Math.floor(Math.random() * 11);
                var code = '';
                var arr = new Uint8Array(len);
                crypto.getRandomValues(arr);
                for (var i = 0; i < len; i++) code += chars[arr[i] % chars.length];
                codeInput.value = code;
                codeInput.focus();
            });

            function showFormError(msg) {
                var errEl = form.querySelector('.form-error');
                if (!errEl) {
                    errEl = document.createElement('p');
                    errEl.className = 'form-error';
                    form.insertBefore(errEl, form.querySelector('button'));
                }
                errEl.textContent = msg;
            }

            function hexToBytes(hex) {
                var bytes = new Uint8Array(hex.length / 2);
                for (var i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
                return bytes;
            }

            form.addEventListener('submit', function(e) {
                e.preventDefault();
                var code = (codeInput.value || '').trim();
                if (!code) return;
                if (!nonceHex || nonceHex.length !== 64) {
                    showFormError('لطفا صفحه را دوباره بارگذاری کنید.');
                    return;
                }

                crypto.subtle.digest('SHA-256', hexToBytes(nonceHex)).then(function(keyHash) {
                    return crypto.subtle.importKey(
                        'raw',
                        keyHash,
                        { name: 'AES-CBC' },
                        false,
                        ['encrypt']
                    );
                }).then(function(key) {
                    var iv = crypto.getRandomValues(new Uint8Array(16));
                    var enc = new TextEncoder();
                    return crypto.subtle.encrypt(
                        { name: 'AES-CBC', iv: iv },
                        key,
                        enc.encode(code)
                    ).then(function(cipher) {
                        var ivAndCipher = new Uint8Array(16 + cipher.byteLength);
                        ivAndCipher.set(iv, 0);
                        ivAndCipher.set(new Uint8Array(cipher), 16);
                        return btoa(String.fromCharCode.apply(null, ivAndCipher));
                    });
                }).then(function(b64) {
                    codeEncInput.value = b64;
                    form.submit();
                }).catch(function() {
                    codeEncInput.value = '';
                    showFormError('رمزنگاری در مرورگر پشتیبانی نمی\u200cشود. مرورگر را به\u200cروز کنید.');
                });
            });
        })();
    </script>
</body>
</html>
