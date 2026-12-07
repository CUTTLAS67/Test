# V2Ray Config Collector

پنل فارسی برای جمع‌آوری لینک‌های کانفیگ از کانال‌های عمومی تلگرام، حذف موارد تکراری و خروجی گرفتن به شکل Subscription (Base64)، JSON و لینک خام.

## امکانات
- افزودن و حذف کانال‌های عمومی با آدرس t.me
- جمع‌آوری دستی از پنل و جمع‌آوری دوره‌ای
- پشتیبانی از vmess، vless، trojan، ss و ssr
- حذف موارد تکراری
- خروجی Subscription، JSON و TXT
- ذخیره اطلاعات در SQLite

> بررسی ساختاری، تضمین‌کننده اتصال یا امن‌بودن کانفیگ نیست. کانفیگ‌های ناشناس را با احتیاط استفاده کنید.

## راه‌اندازی در Render
1. این مخزن را در Render به‌عنوان Web Service متصل کنید.
2. Runtime: Python
3. Build command: `pip install -r requirements.txt`
4. Start command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
5. یک Persistent Disk با مسیر `/data` اضافه کنید.
6. متغیرهای محیطی را تنظیم کنید:
   - `API_ID` و `API_HASH`: از https://my.telegram.org
   - `TELEGRAM_SESSION`: خروجی ابزار auth_session.py
   - `API_KEY`: کلید محرمانه ورود به پنل
   - `DATABASE_PATH=/data/collector.db`
   - `SCAN_INTERVAL_MINUTES=60`
   - `MESSAGE_LIMIT=500`
7. برای ساخت نشست تلگرام، روی رایانه خود اجرا کنید:
   ```bash
   pip install -r requirements.txt
   python auth_session.py
   ```
   شماره تلفن و کد ورود را وارد کنید. مقدار Session را فقط در متغیر محرمانه Render قرار دهید و با کسی به اشتراک نگذارید.
8. پس از Deploy، آدرس سرویس را باز کنید و با API_KEY وارد شوید.

## نکات
- این نسخه از حساب کاربری تلگرام با Telethon استفاده می‌کند؛ فقط کانال‌های عمومی قابل دسترس برای آن حساب خوانده می‌شوند.
- تعداد پیام‌های بررسی‌شده هر کانال محدود است.
- برای اسکن زمان‌بندی‌شده، سرویس باید فعال و پایگاه داده روی فضای پایدار باشد.
- هیچ اطلاعات ورود یا Session را در GitHub commit نکنید.
