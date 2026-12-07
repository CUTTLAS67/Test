import os
from telethon.sync import TelegramClient
from telethon.sessions import StringSession

api_id = int(os.environ.get("API_ID") or input("Telegram API_ID: ").strip())
api_hash = os.environ.get("API_HASH") or input("Telegram API_HASH: ").strip()

with TelegramClient(StringSession(), api_id, api_hash) as client:
    print("\nLogin successful. Save this value as TELEGRAM_SESSION in your hosting environment:\n")
    print(client.session.save())
