# PHP End‑to‑End Encrypted Chat

**چت رمزنگاری‌شده سرتاسری با PHP**

🔗 [https://github.com/irandevin/PHP-Encrypted-Chat](https://github.com/irandevin/PHP-Encrypted-Chat)

### Screenshots / تصاویر

![image-1.jpg](image-1.jpg)

![image-2.jpg](image-2.jpg)

---

## Overview / معرفی

**EN:**  
This project is a simple yet secure chat application built with plain PHP and JavaScript.  
Each chat room has its own secret code that is used to derive AES keys in the browser, so messages and files are **end‑to‑end encrypted**.  
The server stores only encrypted payloads and supports **auto‑delete timers** for messages and files.

**FA (فارسی):**  
این پروژه یک سامانه چت ساده اما امن است که فقط با PHP و جاوااسکریپت نوشته شده است.  
هر اتاق چت یک کد مخصوص به خود دارد که در مرورگر به کلیدهای AES تبدیل می‌شود؛ بنابراین پیام‌ها و فایل‌ها به صورت **رمزنگاری‌شده سرتاسری (End‑to‑End)** رد و بدل می‌شوند.  
سمت سرور فقط داده‌های رمزنگاری‌شده را نگه می‌دارد و امکان **حذف خودکار پیام‌ها و فایل‌ها** را هم دارد.

---

## Features / امکانات

**EN:**

- End‑to‑end encrypted text messages (AES‑CBC in the browser)
- Encrypted file sharing (up to 5 MB, common image/audio/video/text/archive formats)
- Room‑based chat with room code
- Auto‑delete timer per room (10 minutes → 1 week)
- Read receipts (single / double check mark)
- Delete single messages or files for the whole room
- Simple, mobile‑friendly RTL chat UI (Persian)

**FA (فارسی):**

- رمزنگاری سرتاسری پیام‌های متنی (AES‑CBC در مرورگر)
- ارسال فایل رمزنگاری‌شده (تا ۵ مگابایت، فرمت‌های رایج تصویری/صوتی/ویدیویی/متنی/فشرده)
- چت بر اساس اتاق و کد اتاق
- تایمر حذف خودکار برای هر اتاق (از ۱۰ دقیقه تا یک هفته)
- رسید خواندن پیام (تیک تکی/دوتایی)
- حذف تکی پیام‌ها و فایل‌ها برای کل اتاق
- رابط کاربری راست‌به‌چپ و مناسب موبایل (فارسی)

---

## Requirements / پیش‌نیازها

**EN:**

- PHP 7.4+ (or newer)
- SQLite (or another PDO‑compatible database, if you adapt `config.php`)
- A web server (Apache, Nginx, or built‑in PHP server)

**FA (فارسی):**

- PHP نسخه ۷.۴ یا جدیدتر
- SQLite (یا هر دیتابیس سازگار با PDO در صورت تغییر تنظیمات `config.php`)
- یک وب‌سرور (Apache، Nginx یا سرور داخلی PHP)

---

## Installation / نصب

**EN:**

1. Clone the repository into your web server root:

   ```bash
   git clone https://github.com/irandevin/PHP-Encrypted-Chat.git
   ```

2. Configure `config.php` (database path, secrets, and other options).
3. Ensure the web server user has write access to the database/file storage paths.
4. Open the project in your browser via `http://localhost/...`.

**FA (فارسی):**

1. ریپو را داخل روت وب‌سرور خود کلون کنید:

   ```bash
   git clone https://github.com/irandevin/PHP-Encrypted-Chat.git
   ```

2. فایل `config.php` را با مسیر دیتابیس، کلیدها و تنظیمات موردنظر خود تنظیم کنید.
3. مطمئن شوید یوزر وب‌سرور به مسیر دیتابیس و محل ذخیره‌سازی فایل‌ها دسترسی نوشتن دارد.
4. پروژه را از طریق مرورگر و آدرسی مثل `http://localhost/...` باز کنید.

---

## Usage / نحوه استفاده

**EN:**

1. Open the homepage and create or join a room using a room code.
2. Share the room code with the other person via a separate channel.
3. Start chatting – messages and files are encrypted in your browser before being sent.
4. Use the timer icon (⏱) to set an auto‑delete period or delete all messages in the room.

**FA (فارسی):**

1. صفحه اصلی را باز کنید و با یک کد اتاق، اتاق جدید بسازید یا به آن وارد شوید.
2. کد اتاق را از طریق یک کانال جداگانه برای طرف مقابل ارسال کنید.
3. شروع به چت کنید؛ پیام‌ها و فایل‌ها قبل از ارسال در مرورگر شما رمزنگاری می‌شوند.
4. با آیکن ⏱ می‌توانید زمان حذف خودکار را تنظیم کنید یا همه پیام‌های اتاق را حذف کنید.

---

## Security Notes / نکات امنیتی

**EN:**

- Room codes act as shared secrets; use strong, hard‑to‑guess codes.
- For real‑world use, serve the app over **HTTPS** so that keys and traffic are protected in transit.
- Review and harden `config.php`, HTTP security headers, and rate‑limits before production.

**FA (فارسی):**

- کد اتاق در واقع نقش «کلید مشترک» را دارد؛ از کدهای قوی و غیرقابل حدس استفاده کنید.
- برای استفاده جدی، حتماً برنامه را روی **HTTPS** اجرا کنید تا کلیدها و ترافیک در مسیر هم محافظت شوند.
- قبل از استفاده در محیط واقعی، تنظیمات `config.php`، هدرهای امنیتی و محدودیت سرعت ارسال را بازبینی و سخت‌تر کنید.

---

## License / لایسنس

Choose a license and put it here (MIT, GPL, etc.).

نوع لایسنس مدنظرتان (مثل MIT یا GPL) را اینجا قرار دهید.

