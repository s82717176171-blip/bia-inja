#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bia Inja - single-file multi-user chat demo.
Uses only the Python standard library. For public deployment, set DATA_DIR to
persistent storage and run on 0.0.0.0:$PORT.
"""

import os
import re
import json
import time
import hmac
import hashlib
import secrets
import sqlite3
import threading
import base64
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

APP_NAME = "بیا اینجا"
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "bia_inja.sqlite3"
GENERATED_DIR = DATA_DIR / "generated_images"
GENERATED_DIR.mkdir(parents=True, exist_ok=True)
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "").strip()
OPENAI_IMAGE_MODEL = os.environ.get("OPENAI_IMAGE_MODEL", "gpt-image-2.6-flare")
HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", "8000"))
SESSION_DAYS = 30

UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
LOWER = "abcdefghijkmnopqrstuvwxyz"
DIGITS = "23456789"
SYMBOLS = "!@#$%&*+-_=?"
ALL_CHARS = UPPER + LOWER + DIGITS + SYMBOLS

_rate_lock = threading.Lock()
_rate_events = {}


def utc_now():
    return datetime.now(timezone.utc)


def iso_now():
    return utc_now().isoformat()


def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 20000")
    return conn


def init_db():
    with db_connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT NOT NULL UNIQUE,
            code_digest TEXT NOT NULL UNIQUE,
            code_salt TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_digest TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            body TEXT NOT NULL,
            image_path TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_messages_pair_id
        ON messages(sender_id, receiver_id, id);
        CREATE INDEX IF NOT EXISTS idx_sessions_user
        ON sessions(user_id);
        """)
        # Upgrade databases created by earlier versions.
        message_columns = {row[1] for row in db.execute("PRAGMA table_info(messages)").fetchall()}
        if "image_path" not in message_columns:
            db.execute("ALTER TABLE messages ADD COLUMN image_path TEXT")


def normalize_phone(raw):
    phone = re.sub(r"[\s()\-]", "", str(raw or ""))
    if phone.startswith("00"):
        phone = "+" + phone[2:]
    if phone.startswith("09"):
        phone = "+98" + phone[1:]
    elif phone.startswith("98"):
        phone = "+" + phone
    if not re.fullmatch(r"\+[1-9]\d{7,14}", phone):
        raise ValueError("شماره را با کد کشور وارد کن؛ مثلاً ‎+989123456789 یا ‎+4915112345678")
    return phone


def make_code():
    chars = [
        secrets.choice(UPPER),
        secrets.choice(LOWER),
        secrets.choice(DIGITS),
        secrets.choice(SYMBOLS),
    ]
    chars.extend(secrets.choice(ALL_CHARS) for _ in range(12))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def code_digest(code):
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def code_hash(code, salt_hex):
    return hashlib.pbkdf2_hmac(
        "sha256", code.encode("utf-8"), bytes.fromhex(salt_hex), 310_000
    ).hex()


def token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def rate_limit(key, limit, window_seconds):
    now = time.time()
    with _rate_lock:
        events = [t for t in _rate_events.get(key, []) if now - t < window_seconds]
        if len(events) >= limit:
            _rate_events[key] = events
            return False
        events.append(now)
        _rate_events[key] = events
        return True


def make_unique_code(db):
    # The UNIQUE database constraint is the final protection against duplicates.
    for _ in range(100):
        code = make_code()
        digest = code_digest(code)
        if not db.execute("SELECT 1 FROM users WHERE code_digest=?", (digest,)).fetchone():
            return code, digest
    raise RuntimeError("ساخت کد یکتا ممکن نشد؛ دوباره تلاش کن.")


def json_bytes(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


HTML = r'''<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#10152d">
<title>بیا اینجا | پیام‌رسان</title>
<style>
:root{color-scheme:dark;--bg:#090e1e;--panel:#111a31;--panel2:#172442;--line:#29385d;--text:#f4f7ff;--muted:#a9b5d1;--cyan:#4de2ed;--blue:#7187ff;--green:#73efbd}
*{box-sizing:border-box}html,body{margin:0;min-height:100%;font-family:Tahoma,Arial,sans-serif;background:var(--bg);color:var(--text)}
body{min-height:100vh;overflow-x:hidden;background:radial-gradient(ellipse at 12% 8%,#21366d 0,transparent 35%),radial-gradient(ellipse at 88% 90%,#124c5d 0,transparent 34%),#090e1e}
button,input{font:inherit}button{cursor:pointer;border:0}.scene{position:fixed;inset:0;overflow:hidden;pointer-events:none;z-index:0}
.orb{position:absolute;border-radius:50%;filter:blur(1px);opacity:.2;animation:float 13s ease-in-out infinite}
.orb.one{width:230px;height:230px;top:8%;left:5%;background:linear-gradient(135deg,#50e5f4,#746bff)}
.orb.two{width:170px;height:170px;right:4%;bottom:8%;background:linear-gradient(135deg,#60ffc0,#27a7ff);animation-delay:-5s}
.orb.three{width:90px;height:90px;right:20%;top:12%;border:2px solid #9aabff;background:#4f63db55;animation:spin 20s linear infinite}
.orb.four{width:55px;height:55px;left:28%;bottom:12%;border:2px solid #69e4e6;background:#4f63db33;animation:float 9s ease-in-out infinite reverse}
@keyframes float{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(20px,-34px,0)}}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes pulse{0%,100%{box-shadow:0 0 0 0 #5fe4ec22}50%{box-shadow:0 0 0 12px #5fe4ec00}}
.hidden{display:none!important}.auth-wrap{position:relative;z-index:1;min-height:100vh;display:grid;place-items:center;padding:24px}
.auth-card{width:min(100%,460px);padding:30px;background:linear-gradient(155deg,#172443f2,#0e172cf5);border:1px solid #6378ad55;border-radius:27px;box-shadow:0 25px 90px #0008;backdrop-filter:blur(16px)}
.brand-mark{height:74px;width:74px;margin:0 auto 15px;border-radius:24px;display:grid;place-items:center;font-size:34px;background:linear-gradient(140deg,#43deeb,#6475ff);box-shadow:0 10px 35px #4bddea40;animation:pulse 3s infinite}
h1{text-align:center;margin:0;font-size:29px;letter-spacing:-1px}.subtitle{text-align:center;color:var(--muted);font-size:13px;margin:9px 0 24px}
.field{margin:14px 0}.field label{display:block;color:#d4def2;font-size:13px;margin:0 0 8px}
.field input,.composer input{width:100%;border:1px solid #3b4b70;border-radius:13px;background:#0b1429;color:white;padding:14px 15px;outline:none;transition:.2s}
.field input:focus,.composer input:focus{border-color:var(--cyan);box-shadow:0 0 0 3px #4de2ed18}
.btn{padding:14px 17px;border-radius:13px;font-weight:bold;transition:transform .15s,filter .15s}.btn:hover{filter:brightness(1.1);transform:translateY(-1px)}.btn:disabled{opacity:.55;cursor:wait;transform:none}
.primary{width:100%;margin-top:11px;color:#071321;background:linear-gradient(100deg,#58e5e9,#8392ff)}.secondary{width:100%;margin-top:10px;color:#edf4ff;background:#26375a;border:1px solid #40547e}
.status{min-height:24px;text-align:center;color:#ffd28a;font-size:13px;margin-top:12px;line-height:1.8}.code-panel{display:none;margin-top:15px;padding:17px;border-radius:16px;background:#0c302d;border:1px solid #317867;text-align:center}.code-value{direction:ltr;word-break:break-all;color:#8cffd0;font-weight:bold;font-size:19px;letter-spacing:1px;margin:12px 0}.hint{color:#b4c3dd;font-size:11px;line-height:1.9;margin-top:14px}
#chatApp{position:relative;z-index:1;min-height:100vh}.app-shell{width:min(1440px,100%);min-height:100vh;margin:auto;display:grid;grid-template-columns:320px 1fr;background:#0b1325dd;border-inline:1px solid #31406466;backdrop-filter:blur(12px)}
.sidebar{padding:22px;background:#101a31;border-left:1px solid var(--line);display:flex;flex-direction:column;min-height:100vh}.brand-row{display:flex;align-items:center;gap:12px;padding:4px 0 22px}.mini-logo{height:44px;width:44px;display:grid;place-items:center;border-radius:15px;background:linear-gradient(140deg,#43deeb,#6475ff);font-size:22px}.brand-name{font-weight:bold;font-size:20px}.brand-caption{color:var(--muted);font-size:11px;margin-top:4px}.profile{padding:14px;background:#192847;border:1px solid #34466d;border-radius:15px;margin-bottom:20px}.profile-name{font-weight:bold}.profile-phone{font-size:11px;color:var(--muted);margin-top:6px;direction:ltr;text-align:right}.section-label{font-size:12px;color:#aab8d5;margin:0 0 10px}.contact-list{display:grid;gap:8px;overflow:auto;max-height:calc(100vh - 300px)}.contact{display:flex;align-items:center;gap:10px;text-align:right;width:100%;padding:12px;border-radius:13px;color:white;background:#182541;border:1px solid transparent}.contact:hover,.contact.active{background:#21385c;border-color:#4c83a5}.avatar{flex:0 0 37px;height:37px;border-radius:13px;display:grid;place-items:center;background:linear-gradient(140deg,#3a8299,#626baf);font-weight:bold}.contact-text{min-width:0}.contact-name{font-size:13px;font-weight:bold;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.contact-number{direction:ltr;text-align:right;font-size:10px;color:#aab8d5;margin-top:4px}.sidebar-actions{margin-top:auto;padding-top:16px;display:grid;gap:8px}.small-btn{padding:10px;background:#253556;border:1px solid #3c5078;border-radius:11px;color:#eaf1ff;font-size:12px}
.main{min-width:0;display:flex;flex-direction:column;min-height:100vh}.topbar{height:78px;padding:14px 23px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);background:#101a31aa}.conversation-title{font-weight:bold}.conversation-sub{font-size:11px;color:var(--muted);margin-top:5px}.online-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#71edb9;margin-left:6px;box-shadow:0 0 12px #71edb9}.messages{flex:1;min-height:300px;max-height:calc(100vh - 160px);overflow:auto;padding:25px;display:flex;flex-direction:column;gap:12px}.welcome{margin:auto;text-align:center;color:#a9b5d1;line-height:2}.welcome-icon{font-size:42px;margin-bottom:10px;animation:float 5s infinite}.bubble{max-width:min(76%,580px);align-self:flex-start;background:#1a2a49;border:1px solid #34486e;border-radius:17px 17px 17px 5px;padding:12px 15px;box-shadow:0 7px 20px #0002;overflow-wrap:anywhere;white-space:pre-wrap;line-height:1.8}.bubble.mine{align-self:flex-end;background:linear-gradient(140deg,#225b78,#344b88);border-color:#4f82a3;border-radius:17px 17px 5px 17px}.bubble-time{font-size:10px;color:#b9c9df;margin-top:5px}.composer{padding:16px 20px;display:flex;gap:10px;border-top:1px solid var(--line);background:#101a31}.composer input{flex:1;min-width:0}.send-btn{min-width:78px;color:#081522;background:linear-gradient(100deg,#58e5e9,#8392ff)}.image-btn{min-width:105px;color:#f5fbff;background:linear-gradient(100deg,#695cf6,#2388b9);border:1px solid #8a9bff66}.bubble-image{display:block;max-width:min(100%,520px);max-height:520px;width:auto;height:auto;border-radius:13px;margin:2px 0 8px;border:1px solid #ffffff22}.modal{position:fixed;inset:0;z-index:10;background:#020817cc;display:grid;place-items:center;padding:18px}.modal-card{width:min(100%,500px);background:#14213c;border:1px solid #52648f;border-radius:22px;padding:22px;box-shadow:0 25px 90px #000b}.modal-card h2{margin:0 0 8px;font-size:21px}.modal-card p{color:#b4c3dd;font-size:12px;line-height:1.9;margin:0 0 14px}.modal-card textarea{width:100%;min-height:120px;resize:vertical;border:1px solid #3b4b70;border-radius:13px;background:#0b1429;color:white;padding:13px;outline:none;font:inherit;line-height:1.8}.modal-actions{display:flex;gap:9px;margin-top:12px}.modal-actions button{flex:1}.image-status{font-size:12px;color:#a8e8ed;min-height:22px;margin-top:10px;line-height:1.7}.notice{font-size:10px;color:#8292b4;text-align:center;padding:0 12px 12px}
@media(max-width:760px){.app-shell{grid-template-columns:1fr}.sidebar{min-height:unset;padding:13px 15px;border-left:0;border-bottom:1px solid var(--line)}.brand-row{padding:0 0 12px}.profile{display:none}.section-label{margin-bottom:7px}.contact-list{display:flex;max-height:85px;overflow-x:auto;overflow-y:hidden}.contact{min-width:160px}.sidebar-actions{display:flex;padding-top:10px}.small-btn{flex:1}.main{min-height:65vh}.messages{max-height:none;min-height:45vh;padding:15px}.topbar{height:65px;padding:12px 16px}.composer{padding:12px}.send-btn{min-width:65px}.image-btn{min-width:82px;padding-inline:9px}.auth-card{padding:24px 20px}}
</style>
</head>
<body>
<div class="scene" aria-hidden="true"><div class="orb one"></div><div class="orb two"></div><div class="orb three"></div><div class="orb four"></div></div>
<section id="authView" class="auth-wrap">
 <div class="auth-card">
  <div class="brand-mark">✉</div><h1>بیا اینجا</h1><div class="subtitle">یک پیام‌رسان ساده برای گفتگو با دیگران</div>
  <div class="field"><label for="name">نام نمایشی</label><input id="name" maxlength="40" autocomplete="name" placeholder="مثلاً طاها"></div>
  <div class="field"><label for="phone">شماره موبایل با کد کشور</label><input id="phone" maxlength="20" autocomplete="tel" placeholder="+989123456789 یا +4915112345678" dir="ltr"></div>
  <div class="field"><label for="code">کد اختصاصی ۱۶ کاراکتری</label><input id="code" maxlength="16" autocomplete="off" placeholder="کد خودت را وارد کن" dir="ltr"></div>
  <button class="btn primary" id="getCodeBtn" onclick="registerUser()">دریافت کد اختصاصی</button>
  <button class="btn secondary" onclick="loginUser()">ورود به حساب</button>
  <div class="code-panel" id="codePanel"><div>این کد فقط همین یک‌بار نمایش داده می‌شود:</div><div class="code-value" id="newCode"></div><button class="btn secondary" onclick="copyCode()">کپی کد</button><div class="hint">کد را در جای امن نگه دار. اگر گم شود، این نسخه امکان ساخت دوباره یا بازیابی آن را ندارد.</div></div>
  <div class="status" id="authStatus" role="status"></div>
  <div class="hint">توجه: چون پیامک تأیید نداریم، این برنامه مالکیت شماره موبایل را بررسی نمی‌کند. برای آزمایش از شماره واقعی دیگران بدون اجازه استفاده نکن.</div>
 </div>
</section>
<section id="chatApp" class="hidden">
 <div class="app-shell">
  <aside class="sidebar">
   <div class="brand-row"><div class="mini-logo">✉</div><div><div class="brand-name">بیا اینجا</div><div class="brand-caption">گفتگوهایت اینجاست</div></div></div>
   <div class="profile"><div class="profile-name" id="myName"></div><div class="profile-phone" id="myPhone"></div></div>
   <div class="section-label">کاربران ثبت‌نام‌شده</div>
   <div class="contact-list" id="contacts"><div class="hint">در حال دریافت کاربران...</div></div>
   <div class="sidebar-actions"><button class="small-btn" onclick="loadContacts()">به‌روزرسانی فهرست</button><button class="small-btn" onclick="logout()">خروج از حساب</button></div>
  </aside>
  <main class="main">
   <header class="topbar"><div><div class="conversation-title" id="chatTitle">یک گفتگو انتخاب کن</div><div class="conversation-sub" id="chatSub">برای شروع، یکی از کاربران را انتخاب کن.</div></div><div class="online-dot" title="اتصال به سرور"></div></header>
   <div class="messages" id="messages"><div class="welcome"><div class="welcome-icon">✧</div><div>به بیا اینجا خوش آمدی</div><div>از فهرست کاربران، یک گفتگو را انتخاب کن.</div></div></div>
   <form class="composer" id="composer" onsubmit="sendMessage(event)"><input id="messageInput" maxlength="4000" placeholder="پیامت را بنویس..." autocomplete="off"><button class="btn image-btn" type="button" onclick="openImageModal()">✦ ساخت عکس</button><button class="btn send-btn" type="submit">ارسال</button></form>
   <div class="notice">برای ساخت عکس، توضیحت را بنویس. تولید تصویر ممکن است هزینه API داشته باشد.</div>
  </main>
 </div>
</section>
<div id="imageModal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="imageModalTitle">
 <div class="modal-card">
  <h2 id="imageModalTitle">ساخت عکس با هوش مصنوعی</h2>
  <p>توضیح بده چه تصویری می‌خواهی. تصویر ساخته‌شده به همین گفتگوی انتخاب‌شده ارسال می‌شود.</p>
  <textarea id="imagePrompt" maxlength="1000" placeholder="مثلاً: یک جزیره سه‌بعدی زیبا در غروب، سبک سینمایی و رنگ‌های درخشان..."></textarea>
  <div class="image-status" id="imageStatus"></div>
  <div class="modal-actions"><button class="btn primary" id="generateImageBtn" type="button" onclick="generateImage()">ساخت و ارسال عکس</button><button class="btn secondary" type="button" onclick="closeImageModal()">بستن</button></div>
 </div>
</div>
<script>
let authToken=localStorage.getItem('bia_token')||'';
let me=null,currentUser=null,pollTimer=null,lastMessageId=0;
const imageObjectUrls=[];
const $=id=>document.getElementById(id);
function setStatus(text){$('authStatus').textContent=text}
async function api(path,method='GET',data=null){
 const headers={};if(authToken)headers.Authorization='Bearer '+authToken;if(data)headers['Content-Type']='application/json';
 const response=await fetch(path,{method,headers,body:data?JSON.stringify(data):undefined});
 let result={};try{result=await response.json()}catch(e){}
 if(!response.ok)throw new Error(result.error||'ارتباط با سرور برقرار نشد.');return result;
}
async function registerUser(){
 const name=$('name').value.trim(),phone=$('phone').value.trim(),btn=$('getCodeBtn');
 if(name.length<2||!phone){setStatus('نام و شماره موبایل را وارد کن.');return}
 btn.disabled=true;setStatus('در حال ساخت کد اختصاصی...');
 try{const r=await api('/api/register','POST',{name,phone});$('newCode').textContent=r.code;$('code').value=r.code;$('codePanel').style.display='block';setStatus('ثبت‌نام انجام شد. کد را ذخیره کن و سپس وارد شو.');}
 catch(e){setStatus(e.message)}finally{btn.disabled=false}
}
async function copyCode(){try{await navigator.clipboard.writeText($('newCode').textContent);setStatus('کد کپی شد.')}catch(e){setStatus('کد را با دست کپی کن.')}}
async function loginUser(){
 const phone=$('phone').value.trim(),code=$('code').value.trim();if(!phone||!code){setStatus('شماره و کد اختصاصی را وارد کن.');return}
 try{const r=await api('/api/login','POST',{phone,code});authToken=r.token;localStorage.setItem('bia_token',authToken);await openApp()}catch(e){setStatus(e.message)}
}
async function openApp(){
 try{me=await api('/api/me');$('authView').classList.add('hidden');$('chatApp').classList.remove('hidden');$('myName').textContent=me.name;$('myPhone').textContent=me.masked_phone;await loadContacts();clearInterval(pollTimer);pollTimer=setInterval(()=>{if(currentUser)loadMessages(true)},3500)}
 catch(e){authToken='';localStorage.removeItem('bia_token');$('authView').classList.remove('hidden');$('chatApp').classList.add('hidden');setStatus(e.message)}
}
function maskPhone(p){return p.length>6?p.slice(0,3)+'••••'+p.slice(-3):'••••'}
async function loadContacts(){
 try{const r=await api('/api/users'),box=$('contacts');box.innerHTML='';if(!r.users.length){box.innerHTML='<div class="hint">هنوز کاربر دیگری ثبت‌نام نکرده است.</div>';return}
 for(const u of r.users){const b=document.createElement('button');b.className='contact'+(currentUser&&currentUser.id===u.id?' active':'');const av=document.createElement('span');av.className='avatar';av.textContent=(u.name||'?').slice(0,1);const wrap=document.createElement('span');wrap.className='contact-text';const n=document.createElement('span');n.className='contact-name';n.textContent=u.name;const p=document.createElement('span');p.className='contact-number';p.textContent=u.masked_phone;wrap.append(n,p);b.append(av,wrap);b.onclick=()=>selectUser(u);box.appendChild(b)}
 }catch(e){console.error(e)}
}
async function selectUser(u){currentUser=u;lastMessageId=0;$('chatTitle').textContent=u.name;$('chatSub').textContent='گفتگوی خصوصی';await loadContacts();await loadMessages(false)}
async function loadMessages(silent){
 if(!currentUser)return;try{const r=await api('/api/messages?with_user='+encodeURIComponent(currentUser.id));const box=$('messages');if(!silent||r.messages.length!==lastMessageId){box.innerHTML='';if(!r.messages.length){const empty=document.createElement('div');empty.className='welcome';empty.textContent='هنوز پیامی در این گفتگو نیست. اولین پیام را بفرست!';box.appendChild(empty)}
 for(const url of imageObjectUrls)URL.revokeObjectURL(url);imageObjectUrls.length=0;
 for(const m of r.messages){const b=document.createElement('div');b.className='bubble'+(m.sender_id===me.id?' mine':'');if(m.image_path){const img=document.createElement('img');img.className='bubble-image';img.alt='تصویر ساخته‌شده با هوش مصنوعی';img.loading='lazy';b.appendChild(img);loadPrivateImage(m.image_path,img)}if(m.body){const text=document.createElement('div');text.textContent=m.body;b.appendChild(text)}const t=document.createElement('div');t.className='bubble-time';t.textContent=new Date(m.created_at).toLocaleString('fa-IR');b.appendChild(t);box.appendChild(b)}lastMessageId=r.messages.length;box.scrollTop=box.scrollHeight}
 }catch(e){console.error(e)}
}
async function sendMessage(event){event.preventDefault();const input=$('messageInput'),body=input.value.trim();if(!currentUser){alert('اول یک کاربر را انتخاب کن.');return}if(!body)return;try{await api('/api/messages','POST',{receiver_id:currentUser.id,body});input.value='';await loadMessages(false)}catch(e){alert(e.message)}}
async function loadPrivateImage(filename,img){
 try{const response=await fetch('/api/media/'+encodeURIComponent(filename),{headers:{Authorization:'Bearer '+authToken}});if(!response.ok)throw new Error('image');const blob=await response.blob();const objectUrl=URL.createObjectURL(blob);imageObjectUrls.push(objectUrl);img.src=objectUrl}catch(e){img.alt='تصویر در دسترس نیست';img.style.display='none'}
}
function openImageModal(){if(!currentUser){alert('اول یک گفتگو از فهرست کاربران انتخاب کن.');return}$('imagePrompt').value='';$('imageStatus').textContent='';$('imageModal').classList.remove('hidden');$('imagePrompt').focus()}
function closeImageModal(){$('imageModal').classList.add('hidden')}
async function generateImage(){
 if(!currentUser){$('imageStatus').textContent='ابتدا یک گفتگو انتخاب کن.';return}
 const prompt=$('imagePrompt').value.trim(),btn=$('generateImageBtn');if(prompt.length<5){$('imageStatus').textContent='توضیح تصویر را کمی کامل‌تر بنویس.';return}
 btn.disabled=true;btn.textContent='در حال ساخت تصویر...';$('imageStatus').textContent='درخواست ارسال شد؛ ممکن است کمی طول بکشد. این عملیات می‌تواند هزینه API داشته باشد.';
 try{await api('/api/generate-image','POST',{receiver_id:currentUser.id,prompt});$('imageStatus').textContent='تصویر ساخته و ارسال شد.';await loadMessages(false);setTimeout(closeImageModal,900)}catch(e){$('imageStatus').textContent=e.message}
 finally{btn.disabled=false;btn.textContent='ساخت و ارسال عکس'}
}
async function logout(){try{await api('/api/logout','POST',{})}catch(e){}clearInterval(pollTimer);authToken='';me=null;currentUser=null;localStorage.removeItem('bia_token');location.reload()}
if(authToken)openApp();
</script>
</body></html>'''



def generate_openai_image(prompt, user_id):
    """Generate one PNG with the OpenAI Images API; API key stays server-side."""
    if not OPENAI_API_KEY:
        raise RuntimeError("ساخت عکس هنوز فعال نشده است؛ مدیر سرور باید OPENAI_API_KEY را تنظیم کند.")
    payload = {
        "model": OPENAI_IMAGE_MODEL,
        "prompt": prompt,
        "n": 1,
        "size": "1024x1024",
        "quality": "medium",
        "output_format": "png",
        "safety_identifier": hashlib.sha256(f"bia-inja-user-{user_id}".encode()).hexdigest(),
    }
    req = urllib.request.Request(
        "https://api.openai.com/v1/images/generations",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {OPENAI_API_KEY}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8"))
            message = detail.get("error", {}).get("message", "")
        except Exception:
            message = ""
        if exc.code in (401, 403):
            raise RuntimeError("کلید API یا مجوز استفاده از مدل تصویر معتبر نیست.")
        if exc.code == 429:
            raise RuntimeError("سهمیه یا اعتبار سرویس تصویر کافی نیست؛ تنظیمات API را بررسی کن.")
        raise RuntimeError(message[:300] if message else f"سرویس تصویر خطای {exc.code} برگرداند.")
    except urllib.error.URLError:
        raise RuntimeError("اتصال سرور به سرویس ساخت تصویر برقرار نشد.")
    data = result.get("data") or []
    if not data or not data[0].get("b64_json"):
        raise RuntimeError("سرویس تصویر خروجی قابل استفاده برنگرداند.")
    try:
        image_bytes = base64.b64decode(data[0]["b64_json"], validate=True)
    except Exception:
        raise RuntimeError("فایل تصویر دریافتی معتبر نیست.")
    if len(image_bytes) > 15 * 1024 * 1024:
        raise RuntimeError("حجم تصویر بیشتر از حد مجاز است.")
    if not image_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("خروجی سرویس PNG معتبر نیست.")
    filename = secrets.token_hex(16) + ".png"
    destination = GENERATED_DIR / filename
    destination.write_bytes(image_bytes)
    return filename


class Handler(BaseHTTPRequestHandler):
    server_version = "BiaInja/1.0"

    def log_message(self, fmt, *args):
        # Avoid writing phone numbers or request payloads to logs.
        super().log_message(fmt, *args)

    def send_bytes(self, status, body, content_type="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, obj):
        self.send_bytes(status, json_bytes(obj))

    def body_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 16_384:
            raise ValueError("درخواست بیش از حد بزرگ است.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("اطلاعات ارسالی معتبر نیست.")
        if not isinstance(data, dict):
            raise ValueError("ساختار اطلاعات ارسالی معتبر نیست.")
        return data

    def client_key(self):
        return self.client_address[0]

    def current_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        raw_token = auth[7:].strip()
        if not raw_token:
            return None
        with db_connect() as db:
            row = db.execute("""
                SELECT u.id,u.name,u.phone,u.created_at,s.expires_at
                FROM sessions s JOIN users u ON u.id=s.user_id
                WHERE s.token_digest=?
            """, (token_digest(raw_token),)).fetchone()
            if not row:
                return None
            try:
                expiry = datetime.fromisoformat(row["expires_at"])
            except Exception:
                return None
            if expiry < utc_now():
                db.execute("DELETE FROM sessions WHERE token_digest=?", (token_digest(raw_token),))
                return None
            return row

    def require_user(self):
        user = self.current_user()
        if not user:
            self.send_json(401, {"error": "نشست معتبر نیست؛ دوباره وارد شو."})
            return None
        return user

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self.send_bytes(200, HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/health":
            self.send_json(200, {"status": "ok", "app": APP_NAME})
            return
        if path == "/api/me":
            user = self.require_user()
            if not user:
                return
            self.send_json(200, {
                "id": user["id"], "name": user["name"],
                "masked_phone": mask_phone(user["phone"])
            })
            return
        if path == "/api/users":
            user = self.require_user()
            if not user:
                return
            with db_connect() as db:
                rows = db.execute("""
                    SELECT id,name,phone FROM users WHERE id<>? ORDER BY name COLLATE NOCASE
                """, (user["id"],)).fetchall()
            self.send_json(200, {"users": [
                {"id": r["id"], "name": r["name"], "masked_phone": mask_phone(r["phone"])}
                for r in rows
            ]})
            return
        if path == "/api/messages":
            user = self.require_user()
            if not user:
                return
            query = parse_qs(parsed.query)
            try:
                other_id = int(query.get("with_user", [""])[0])
            except Exception:
                self.send_json(400, {"error": "گفتگوی انتخاب‌شده معتبر نیست."})
                return
            with db_connect() as db:
                other = db.execute("SELECT id FROM users WHERE id=?", (other_id,)).fetchone()
                if not other or other_id == user["id"]:
                    self.send_json(404, {"error": "کاربر پیدا نشد."})
                    return
                rows = db.execute("""
                    SELECT id,sender_id,receiver_id,body,image_path,created_at FROM messages
                    WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)
                    ORDER BY id ASC LIMIT 500
                """, (user["id"], other_id, other_id, user["id"])).fetchall()
            self.send_json(200, {"messages": [dict(r) for r in rows]})
            return
        if path.startswith("/api/media/"):
            user = self.require_user()
            if not user:
                return
            filename = path.rsplit("/", 1)[-1]
            if not re.fullmatch(r"[a-f0-9]{32}\.png", filename):
                self.send_json(404, {"error": "تصویر پیدا نشد."})
                return
            with db_connect() as db:
                allowed = db.execute("""
                    SELECT 1 FROM messages
                    WHERE image_path=? AND (sender_id=? OR receiver_id=?)
                    LIMIT 1
                """, (filename, user["id"], user["id"])).fetchone()
            image_file = GENERATED_DIR / filename
            if not allowed or not image_file.is_file():
                self.send_json(404, {"error": "تصویر پیدا نشد."})
                return
            self.send_bytes(200, image_file.read_bytes(), "image/png")
            return
        self.send_json(404, {"error": "صفحه پیدا نشد."})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self.body_json()
            if path == "/api/register":
                if not rate_limit("reg:" + self.client_key(), 5, 3600):
                    self.send_json(429, {"error": "تعداد ثبت‌نام از این اتصال زیاد است. بعداً دوباره تلاش کن."})
                    return
                name = str(data.get("name", "")).strip()
                if len(name) < 2 or len(name) > 40:
                    self.send_json(400, {"error": "نام باید بین ۲ تا ۴۰ نویسه باشد."})
                    return
                phone = normalize_phone(data.get("phone", ""))
                with db_connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    if db.execute("SELECT 1 FROM users WHERE phone=?", (phone,)).fetchone():
                        self.send_json(409, {"error": "این شماره قبلاً کد اختصاصی گرفته است؛ کد قبلی را وارد کن."})
                        return
                    code, digest = make_unique_code(db)
                    salt = secrets.token_hex(16)
                    hashed = code_hash(code, salt)
                    db.execute("""
                        INSERT INTO users(name,phone,code_digest,code_salt,code_hash,created_at)
                        VALUES(?,?,?,?,?,?)
                    """, (name, phone, digest, salt, hashed, iso_now()))
                self.send_json(201, {"success": True, "code": code, "message": "کد اختصاصی ساخته شد؛ آن را ذخیره کن."})
                return

            if path == "/api/login":
                if not rate_limit("login:" + self.client_key(), 20, 600):
                    self.send_json(429, {"error": "تلاش‌های ورود زیاد بوده است؛ ده دقیقه بعد دوباره امتحان کن."})
                    return
                phone = normalize_phone(data.get("phone", ""))
                code = str(data.get("code", ""))
                if len(code) != 16:
                    self.send_json(401, {"error": "شماره یا کد اشتباه است."})
                    return
                with db_connect() as db:
                    user = db.execute("SELECT id,code_salt,code_hash FROM users WHERE phone=?", (phone,)).fetchone()
                    if not user:
                        self.send_json(401, {"error": "شماره یا کد اشتباه است."})
                        return
                    submitted = code_hash(code, user["code_salt"])
                    if not hmac.compare_digest(submitted, user["code_hash"]):
                        self.send_json(401, {"error": "شماره یا کد اشتباه است."})
                        return
                    token = secrets.token_urlsafe(40)
                    expiry = utc_now() + timedelta(days=SESSION_DAYS)
                    db.execute("INSERT INTO sessions(token_digest,user_id,expires_at) VALUES(?,?,?)",
                               (token_digest(token), user["id"], expiry.isoformat()))
                self.send_json(200, {"success": True, "token": token})
                return

            if path == "/api/generate-image":
                user = self.require_user()
                if not user:
                    return
                prompt = str(data.get("prompt", "")).strip()
                try:
                    receiver_id = int(data.get("receiver_id"))
                except Exception:
                    self.send_json(400, {"error": "ابتدا یک گفتگوی معتبر انتخاب کن."})
                    return
                if len(prompt) < 5 or len(prompt) > 1000:
                    self.send_json(400, {"error": "توضیح عکس باید بین ۵ تا ۱۰۰۰ نویسه باشد."})
                    return
                if receiver_id == user["id"]:
                    self.send_json(400, {"error": "گیرنده تصویر معتبر نیست."})
                    return
                if not OPENAI_API_KEY:
                    self.send_json(503, {"error": "ساخت عکس هنوز فعال نشده است؛ مدیر سرور باید کلید API تصویر را در تنظیمات سرور قرار دهد."})
                    return
                with db_connect() as db:
                    if not db.execute("SELECT 1 FROM users WHERE id=?", (receiver_id,)).fetchone():
                        self.send_json(404, {"error": "کاربر گیرنده پیدا نشد."})
                        return
                    cutoff = (utc_now() - timedelta(hours=1)).isoformat()
                    used = db.execute("""
                        SELECT COUNT(*) FROM messages
                        WHERE sender_id=? AND image_path IS NOT NULL AND created_at>=?
                    """, (user["id"], cutoff)).fetchone()[0]
                    if used >= 3:
                        self.send_json(429, {"error": "برای هر حساب حداکثر ۳ تصویر در ساعت مجاز است."})
                        return
                try:
                    filename = generate_openai_image(prompt, user["id"])
                except RuntimeError as exc:
                    self.send_json(502, {"error": str(exc)})
                    return
                try:
                    with db_connect() as db:
                        cur = db.execute("""
                            INSERT INTO messages(sender_id,receiver_id,body,image_path,created_at)
                            VALUES(?,?,?,?,?)
                        """, (user["id"], receiver_id, prompt, filename, iso_now()))
                        message_id = cur.lastrowid
                except Exception:
                    try:
                        (GENERATED_DIR / filename).unlink(missing_ok=True)
                    except Exception:
                        pass
                    raise
                self.send_json(201, {"success": True, "id": message_id, "image_path": filename})
                return

            if path == "/api/messages":
                user = self.require_user()
                if not user:
                    return
                try:
                    receiver_id = int(data.get("receiver_id"))
                except Exception:
                    self.send_json(400, {"error": "گیرنده پیام معتبر نیست."})
                    return
                body = str(data.get("body", "")).strip()
                if not body or len(body) > 4000:
                    self.send_json(400, {"error": "پیام باید بین ۱ تا ۴۰۰۰ نویسه باشد."})
                    return
                if receiver_id == user["id"]:
                    self.send_json(400, {"error": "نمی‌توانی برای خودت پیام بفرستی."})
                    return
                with db_connect() as db:
                    if not db.execute("SELECT 1 FROM users WHERE id=?", (receiver_id,)).fetchone():
                        self.send_json(404, {"error": "کاربر گیرنده پیدا نشد."})
                        return
                    cur = db.execute("""
                        INSERT INTO messages(sender_id,receiver_id,body,created_at)
                        VALUES(?,?,?,?)
                    """, (user["id"], receiver_id, body, iso_now()))
                    message_id = cur.lastrowid
                self.send_json(201, {"success": True, "id": message_id})
                return

            if path == "/api/logout":
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Bearer "):
                    with db_connect() as db:
                        db.execute("DELETE FROM sessions WHERE token_digest=?", (token_digest(auth[7:].strip()),))
                self.send_json(200, {"success": True})
                return

            self.send_json(404, {"error": "مسیر پیدا نشد."})
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "این شماره قبلاً ثبت شده یا کد تکراری بوده است؛ دوباره تلاش کن."})
        except Exception:
            self.send_json(500, {"error": "خطای داخلی سرور رخ داد."})


def mask_phone(phone):
    if len(phone) <= 6:
        return "••••"
    return phone[:3] + "••••" + phone[-3:]


def main():
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"{APP_NAME} is running at http://127.0.0.1:{PORT}")
    print(f"Database: {DB_PATH}")
    print("Keep this window open while the app is running.")
    if OPENAI_API_KEY:
        print(f"AI image generation enabled ({OPENAI_IMAGE_MODEL}).")
    else:
        print("AI image generation is disabled: set OPENAI_API_KEY on the server to enable it.")
    server.serve_forever()


if __name__ == "__main__":
    main()
