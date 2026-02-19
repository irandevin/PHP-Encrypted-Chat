<?php
require_once __DIR__ . '/config.php';
initDb();

if (isset($_GET['logout'])) {
    setcookie('chat_room', '', time() - 3600, '/', '', false, true);
    header('Location: index.php');
    exit;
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
    <title>ارتباط کارفرما و فریلنسر</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="page-landing">
    <div class="landing">
        <div class="landing-icon" aria-hidden="true"></div>
        <h1>ارتباط کارفرما با فریلنسرها</h1>
        <p class="landing-desc">اپ ساده و امن برای گفت‌وگو و همکاری بین کارفرما و فریلنسرها.</p>
        <div class="landing-more">
            <p>با این سامانه می‌توانید بدون نیاز به نصب اپلیکیشن، از طریق مرورگر با تیم یا کارفرما/فریلنسر خود در یک اتاق چت خصوصی ارتباط برقرار کنید. هر اتاق با یک کد یکتا شناسایی می‌شود و فقط کسانی که این کد را دارند می‌توانند وارد گفت‌وگو شوند.</p>
            <p>طراحی مینیمال و موبایل‌اول باعث شده روی گوشی و تبلت هم راحت استفاده شود و فضای چت شبیه اپ‌های پیام‌رسان باشد.</p>
        </div>
    </div>
</body>
</html>
