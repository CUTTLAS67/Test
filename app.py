import os, re, json, base64, sqlite3, asyncio, time
from datetime import datetime, timezone
from urllib.parse import urlparse
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import HTMLResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from telethon import TelegramClient
from telethon.sessions import StringSession

API_ID = int(os.getenv("API_ID", "0") or 0)
API_HASH = os.getenv("API_HASH", "")
TG_SESSION = os.getenv("TELEGRAM_SESSION", "")
API_KEY = os.getenv("API_KEY", "")
DB_PATH = os.getenv("DATABASE_PATH", "./data/collector.db")
INTERVAL = max(5, int(os.getenv("SCAN_INTERVAL_MINUTES", "60")))
MESSAGE_LIMIT = max(50, min(5000, int(os.getenv("MESSAGE_LIMIT", "500"))))
PROTOCOLS = ("vmess", "vless", "trojan", "ss", "ssr")
URI_RE = re.compile(r"(?i)\\b(vmess|vless|trojan|ss|ssr)://[^\\s<>\\"']+")
client = None
scan_lock = asyncio.Lock()
last_scan = None
last_error = None
next_auto_scan = None

def db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS channels (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
        url TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        added_at TEXT NOT NULL, last_scanned TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS configs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, uri TEXT UNIQUE NOT NULL,
        protocol TEXT NOT NULL, source TEXT NOT NULL, found_at TEXT NOT NULL)""")
    conn.commit()
    return conn

def auth(x_api_key: str = Header(default="")):
    if not API_KEY:
        raise HTTPException(503, "API_KEY روی سرور تنظیم نشده است")
    if x_api_key != API_KEY:
        raise HTTPException(401, "کلید دسترسی نامعتبر است")

def clean_uri(raw):
    return raw.rstrip(".,;:!?)،؛»]}")
def valid_uri(uri):
    if len(uri) > 12000 or " " in uri:
        return False
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in PROTOCOLS:
        return False
    payload = uri.split("://", 1)[1]
    if not payload:
        return False
    if scheme == "vmess":
        try:
            decoded = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
            data = json.loads(decoded.decode("utf-8"))
            return isinstance(data, dict) and bool(data.get("add") or data.get("host"))
        except Exception:
            return False
    if scheme in ("vless", "trojan", "ss", "ssr"):
        return len(payload) >= 8 and ("@" in payload or scheme in ("ss", "ssr"))
    return False

def channel_name(value):
    value = value.strip()
    m = re.search(r"(?:https?://)?t\.me/([A-Za-z0-9_]{5,})", value)
    if m:
        name = m.group(1)
    elif re.fullmatch(r"[A-Za-z0-9_]{5,}", value):
        name = value
    else:
        raise HTTPException(400, "لینک کانال عمومی t.me معتبر نیست")
    if name.lower() in ("s", "joinchat", "addstickers", "proxy"):
        raise HTTPException(400, "این آدرس، کانال عمومی قابل پشتیبانی نیست")
    return name

async def scan_all():
    global last_scan, last_error
    if client is None or not client.is_connected():
        raise RuntimeError("اتصال تلگرام برقرار نیست؛ TELEGRAM_SESSION را بررسی کنید")
    async with scan_lock:
        conn = db()
        channels = conn.execute("SELECT * FROM channels WHERE enabled=1").fetchall()
        found = added = checked = 0
        try:
            for ch in channels:
                try:
                    entity = await client.get_entity(ch["username"])
                    async for msg in client.iter_messages(entity, limit=MESSAGE_LIMIT):
                        checked += 1
                        body = msg.message or ""
                        for match in URI_RE.findall(body):
                            pass
                        for raw in URI_RE.finditer(body):
                            uri = clean_uri(raw.group(0))
                            if valid_uri(uri):
                                found += 1
                                cur = conn.execute(
                                    "INSERT OR IGNORE INTO configs(uri,protocol,source,found_at) VALUES(?,?,?,?)",
                                    (uri, uri.split("://",1)[0].lower(), ch["url"], datetime.now(timezone.utc).isoformat()))
                                added += cur.rowcount
                    conn.execute("UPDATE channels SET last_scanned=? WHERE id=?",
                                 (datetime.now(timezone.utc).isoformat(), ch["id"]))
                    conn.commit()
                except Exception as e:
                    last_error = f"{ch['username']}: {str(e)[:180]}"
            last_scan = datetime.now(timezone.utc).isoformat()
            last_error = last_error if last_error else None
            return {"channels":len(channels), "messages_checked":checked, "matches":found,
                    "new_configs":added, "completed_at":last_scan, "last_error":last_error}
        finally:
            conn.close()

async def scheduler():
    global next_auto_scan
    while True:
        next_auto_scan = datetime.now(timezone.utc).timestamp() + INTERVAL * 60
        await asyncio.sleep(INTERVAL * 60)
        try:
            await scan_all()
        except Exception as e:
            global last_error
            last_error = str(e)[:250]

@asynccontextmanager
async def lifespan(app):
    global client
    db().close()
    if API_ID and API_HASH and TG_SESSION:
        client = TelegramClient(StringSession(TG_SESSION), API_ID, API_HASH)
        await client.connect()
        if not await client.is_user_authorized():
            client = None
    task = asyncio.create_task(scheduler())
    yield
    task.cancel()
    if client and client.is_connected():
        await client.disconnect()

app = FastAPI(title="V2Ray Config Collector", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

class ChannelIn(BaseModel):
    url: str = Field(min_length=5, max_length=250)

@app.get("/", response_class=HTMLResponse)
def home():
    return HTML

@app.get("/api/status", dependencies=[Depends(auth)])
def status():
    conn=db()
    channels=conn.execute("SELECT COUNT(*) n FROM channels WHERE enabled=1").fetchone()["n"]
    configs=conn.execute("SELECT COUNT(*) n FROM configs").fetchone()["n"]
    conn.close()
    return {"telegram_connected":bool(client and client.is_connected()),"channels":channels,
            "configs":configs,"last_scan":last_scan,"last_error":last_error,
            "next_auto_scan":next_auto_scan,"interval_minutes":INTERVAL}

@app.get("/api/channels", dependencies=[Depends(auth)])
def list_channels():
    conn=db(); rows=[dict(x) for x in conn.execute("SELECT * FROM channels ORDER BY added_at DESC")]
    conn.close(); return rows

@app.post("/api/channels", dependencies=[Depends(auth)])
def add_channel(item:ChannelIn):
    name=channel_name(item.url)
    url=f"https://t.me/{name}"
    conn=db()
    try:
        conn.execute("INSERT INTO channels(username,url,added_at) VALUES(?,?,?)",
                     (name,url,datetime.now(timezone.utc).isoformat()))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close(); raise HTTPException(409,"این کانال قبلاً اضافه شده است")
    conn.close(); return {"ok":True,"username":name,"url":url}

@app.delete("/api/channels/{channel_id}", dependencies=[Depends(auth)])
def delete_channel(channel_id:int):
    conn=db(); cur=conn.execute("DELETE FROM channels WHERE id=?",(channel_id,)); conn.commit(); conn.close()
    if not cur.rowcount: raise HTTPException(404,"کانال پیدا نشد")
    return {"ok":True}

@app.post("/api/scan", dependencies=[Depends(auth)])
async def manual_scan():
    try: return await scan_all()
    except Exception as e: raise HTTPException(503,str(e))

@app.get("/api/configs", dependencies=[Depends(auth)])
def configs():
    conn=db(); rows=[dict(x) for x in conn.execute("SELECT * FROM configs ORDER BY id DESC")]
    conn.close()
    return {"items":rows,"total":len(rows)}

@app.delete("/api/configs", dependencies=[Depends(auth)])
def clear_configs():
    conn=db(); conn.execute("DELETE FROM configs"); conn.commit(); conn.close()
    return {"ok":True}

@app.get("/export/links", dependencies=[Depends(auth)])
def export_links():
    conn=db(); rows=conn.execute("SELECT uri FROM configs ORDER BY id").fetchall(); conn.close()
    return Response("\n".join(x["uri"] for x in rows),media_type="text/plain",
                    headers={"Content-Disposition":"attachment; filename=v2ray-links.txt"})

@app.get("/export/subscription", dependencies=[Depends(auth)])
def export_subscription():
    conn=db(); rows=conn.execute("SELECT uri FROM configs ORDER BY id").fetchall(); conn.close()
    raw="\n".join(x["uri"] for x in rows).encode()
    encoded=base64.b64encode(raw).decode()
    return Response(encoded,media_type="text/plain",
                    headers={"Content-Disposition":"attachment; filename=subscription.txt"})

@app.get("/export/json", dependencies=[Depends(auth)])
def export_json():
    conn=db(); rows=[dict(x) for x in conn.execute("SELECT uri,protocol,source,found_at FROM configs ORDER BY id")]; conn.close()
    return Response(json.dumps({"generated_at":datetime.now(timezone.utc).isoformat(),"total":len(rows),"configs":rows},ensure_ascii=False,indent=2),
                    media_type="application/json",
                    headers={"Content-Disposition":"attachment; filename=v2ray-configs.json"})

HTML = r"""
<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>جمع‌آوری کانفیگ V2Ray</title><style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#131e30;--line:#26364d;--muted:#9aabc1;--text:#edf4ff;--green:#29c58a;--blue:#609cff;--red:#ff7474}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(145deg,#0b1220,#101d31);color:var(--text);font-family:Tahoma,Arial,sans-serif;line-height:1.8}
main{max-width:1080px;margin:36px auto;padding:0 18px}.head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:22px}
h1{font-size:25px;margin:0}.sub{color:var(--muted);font-size:13px}.panel{background:#131e30;border:1px solid var(--line);border-radius:18px;padding:20px;margin:16px 0;box-shadow:0 12px 35px #0002}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.stat{background:#0e1929;border:1px solid var(--line);border-radius:14px;padding:15px}.num{font-size:26px;font-weight:bold;color:var(--green)}.label{font-size:12px;color:var(--muted)}
input,textarea{width:100%;background:#0b1524;color:var(--text);border:1px solid #34465f;border-radius:10px;padding:12px;font:inherit;outline:none}textarea{min-height:90px;resize:vertical}
button,a.btn{border:0;border-radius:10px;padding:10px 16px;font:inherit;font-size:13px;cursor:pointer;text-decoration:none;display:inline-block;background:var(--blue);color:#071326;font-weight:bold}
button.secondary,a.secondary{background:#263950;color:var(--text)}button.danger{background:#5b2932;color:#ffd9df}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row input{flex:1;min-width:220px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:right;padding:10px;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:normal}
.pill{display:inline-block;padding:2px 9px;border-radius:20px;background:#153e35;color:#7ce6bc;font-size:11px}
#notice{margin:12px 0;color:#a8c7ff;font-size:13px;white-space:pre-wrap}.hidden{display:none}.foot{color:var(--muted);font-size:11px;text-align:center;margin:25px}
@media(max-width:700px){.grid{grid-template-columns:repeat(2,1fr)}h1{font-size:20px}.panel{padding:15px}table{font-size:11px}}
</style></head><body><main>
<div class="head"><div><h1>⚡ گردآورنده کانفیگ V2Ray</h1><div class="sub">مدیریت کانال‌های عمومی تلگرام و ساخت Subscription</div></div><span class="pill" id="connection">در انتظار ورود</span></div>
<section class="panel" id="login"><b>ورود به پنل</b><p class="sub">کلید دسترسی سرور را وارد کنید. این کلید در مرورگر ذخیره می‌شود.</p><div class="row"><input id="key" type="password" placeholder="API Key سرور"><button onclick="login()">ورود</button></div></section>
<div id="app" class="hidden">
<section class="grid">
<div class="stat"><div class="num" id="sChannels">0</div><div class="label">کانال فعال</div></div>
<div class="stat"><div class="num" id="sConfigs">0</div><div class="label">کانفیگ ذخیره‌شده</div></div>
<div class="stat"><div class="num" id="sLast">—</div><div class="label">آخرین بررسی</div></div>
<div class="stat"><div class="num" id="sAuto">—</div><div class="label">فاصله بررسی خودکار</div></div>
</section>
<section class="panel"><b>افزودن کانال عمومی</b><p class="sub">لینک t.me یا نام کاربری کانال را وارد کنید.</p><div class="row"><input id="channel" placeholder="https://t.me/channelname"><button onclick="addChannel()">افزودن کانال</button></div>
<div class="actions"><button onclick="scan()">▶ شروع جمع‌آوری دستی</button><button class="secondary" onclick="refresh()">↻ بروزرسانی</button></div><div id="notice"></div></section>
<section class="panel"><b>کانال‌های ثبت‌شده</b><div style="overflow:auto"><table><thead><tr><th>کانال</th><th>آخرین بررسی</th><th>عملیات</th></tr></thead><tbody id="channels"></tbody></table></div></section>
<section class="panel"><b>خروجی کانفیگ‌ها</b><p class="sub">Subscription را در برنامه V2Ray به‌عنوان آدرس اشتراک یا فایل وارد کنید.</p><div class="actions"><a class="btn" href="#" onclick="downloadFile('/export/subscription');return false">دانلود Subscription</a><a class="btn secondary" href="#" onclick="downloadFile('/export/json');return false">دانلود JSON</a><a class="btn secondary" href="#" onclick="downloadFile('/export/links');return false">دانلود لینک خام</a><button class="danger" onclick="clearConfigs()">پاک‌کردن کانفیگ‌ها</button></div></section>
<section class="panel"><b>کانفیگ‌های استخراج‌شده</b><div style="overflow:auto"><table><thead><tr><th>پروتکل</th><th>منبع</th><th>تاریخ</th></tr></thead><tbody id="configs"></tbody></table></div></section>
</div><div class="foot">V2Ray Config Collector · نسخه آزمایشی · کانفیگ‌ها را پیش از استفاده از نظر امنیت و اعتماد بررسی کنید.</div></main>
<script>
let token=localStorage.getItem('collector_key')||'';
const $=id=>document.getElementById(id);
async function api(path,opts={}){opts.headers={...(opts.headers||{}),'X-API-Key':token};if(opts.body)opts.headers['Content-Type']='application/json';let r=await fetch(path,opts);let d=await r.json().catch(()=>({detail:'پاسخ نامعتبر سرور'}));if(!r.ok)throw Error(d.detail||'خطا');return d}
function msg(t){$('notice').textContent=t}
async function login(){token=$('key').value.trim();try{await refresh();localStorage.setItem('collector_key',token);$('login').classList.add('hidden');$('app').classList.remove('hidden')}catch(e){alert(e.message)}}
async function refresh(){let [s,c,items]=await Promise.all([api('/api/status'),api('/api/channels'),api('/api/configs')]);$('connection').textContent=s.telegram_connected?'تلگرام متصل است':'تلگرام متصل نیست';$('connection').style.color=s.telegram_connected?'#7ce6bc':'#ff9999';$('sChannels').textContent=s.channels;$('sConfigs').textContent=s.configs;$('sLast').textContent=s.last_scan?new Date(s.last_scan).toLocaleTimeString('fa-IR'):'—';$('sAuto').textContent=s.interval_minutes+' دقیقه';
$('channels').innerHTML=c.map(x=>'<tr><td>'+esc(x.url)+'</td><td>'+(x.last_scanned?new Date(x.last_scanned).toLocaleString('fa-IR'):'—')+'</td><td><button class="danger" onclick="removeChannel('+x.id+')">حذف</button></td></tr>').join('')||'<tr><td colspan="3">هنوز کانالی ثبت نشده است.</td></tr>';
$('configs').innerHTML=items.items.slice(0,100).map(x=>'<tr><td><span class="pill">'+esc(x.protocol)+'</span></td><td>'+esc(x.source)+'</td><td>'+new Date(x.found_at).toLocaleDateString('fa-IR')+'</td></tr>').join('')||'<tr><td colspan="3">هنوز کانفیگی استخراج نشده است.</td></tr>';
if(s.last_error)msg('آخرین خطا: '+s.last_error)}
function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function addChannel(){try{await api('/api/channels',{method:'POST',body:JSON.stringify({url:$('channel').value})});$('channel').value='';msg('کانال اضافه شد.');await refresh()}catch(e){msg(e.message)}}
async function removeChannel(id){if(!confirm('این کانال حذف شود؟'))return;try{await api('/api/channels/'+id,{method:'DELETE'});await refresh()}catch(e){msg(e.message)}}
async function scan(){msg('در حال بررسی کانال‌ها؛ این فرایند ممکن است چند دقیقه طول بکشد...');try{let r=await api('/api/scan',{method:'POST'});msg('بررسی تمام شد. پیام بررسی‌شده: '+r.messages_checked+' | کانفیگ جدید: '+r.new_configs);await refresh()}catch(e){msg('خطا: '+e.message)}}
async function clearConfigs(){if(!confirm('تمام کانفیگ‌های ذخیره‌شده پاک شوند؟'))return;try{await api('/api/configs',{method:'DELETE'});await refresh()}catch(e){msg(e.message)}}
async function downloadFile(path){try{let r=await fetch(path,{headers:{'X-API-Key':token}});if(!r.ok)throw Error('دانلود ناموفق بود');let b=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=path.split('/').pop()+ (path.endsWith('/subscription')?'.txt':path.endsWith('/links')?'.txt':'');a.click();URL.revokeObjectURL(a.href)}catch(e){msg(e.message)}}
if(token){$('key').value=token;login()}
</script></body></html>
"""
