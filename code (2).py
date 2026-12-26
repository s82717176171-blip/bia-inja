#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bia Inja - single-file Persian messenger.
Run locally: python bia_inja.py
Optional AI: set OPENAI_API_KEY in the environment. Never put API keys in this file.
"""
import os, re, json, time, hmac, hashlib, secrets, sqlite3, threading, base64, mimetypes
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from pathlib import Path
from datetime import datetime

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get('DATA_DIR', APP_DIR / 'bia_inja_data'))
UPLOAD_DIR = DATA_DIR / 'uploads'
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / 'bia_inja.sqlite3'
PORT = int(os.environ.get('PORT', '8000'))
HOST = os.environ.get('HOST', '127.0.0.1')
ADMIN_KEY = os.environ.get('ADMIN_KEY', '')
OPENAI_API_KEY = os.environ.get('OPENAI_API_KEY', '')
MAX_BODY = 8 * 1024 * 1024
COOKIE_SECURE = os.environ.get('COOKIE_SECURE', '0') == '1'
LOCK = threading.RLock()

def db():
    c = sqlite3.connect(DB_PATH, timeout=20)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    return c

def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
          phone TEXT NOT NULL UNIQUE, passhash TEXT NOT NULL,
          created REAL NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS messages(
          id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL,
          receiver_id INTEGER NOT NULL, body TEXT NOT NULL,
          created_at REAL NOT NULL, is_read INTEGER DEFAULT 0,
          FOREIGN KEY(sender_id) REFERENCES users(id),
          FOREIGN KEY(receiver_id) REFERENCES users(id));
        CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, receiver_id);
        ''')

# -------------------- Utility Functions -------------------- #

def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex()
    return f'{salt}${hashed}'

def verify_password(password, stored):
    try:
        salt, hashed = stored.split('$')
        test = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex()
        return secrets.compare_digest(test, hashed)
    except Exception:
        return False

def generate_token():
    return secrets.token_urlsafe(32)

def get_current_user(handler):
    cookie = handler.headers.get('Cookie', '')
    match = re.search(r'bia_session=([^;]+)', cookie)
    if not match:
        return None
    token = match.group(1)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        row = c.execute('''
            SELECT users.* FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ? AND sessions.expires > ?
        ''', (token_hash, time.time())).fetchone()
        if row:
            return dict(row)
    return None

def is_admin(handler):
    user = get_current_user(handler)
    return user and user['is_admin'] == 1

# -------------------- Request Handler -------------------- #

class Handler(BaseHTTPRequestHandler):
    server_version = 'BiaInja/1.0'

    def log_message(self, format, *args):
        pass  # Silence default logging

    def _send_json(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status, html):
        body = html.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path, content_type=None):
        try:
            with open(path, 'rb') as f:
                data = f.read()
            if not content_type:
                content_type = mimetypes.guess_type(path)[0] or 'application/octet-stream'
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except FileNotFoundError:
            self._send_json(404, {'error': 'File not found'})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # Serve static files
        if path == '/':
            self._send_html(200, HTML)

        elif path.startswith('/uploads/'):
            filename = path.split('/')[-1]
            filepath = UPLOAD_DIR / filename
            if filepath.exists():
                self._send_file(str(filepath))
            else:
                self._send_json(404, {'error': 'File not found'})

        elif path == '/api/users':
            user = get_current_user(self)
            if not user:
                self._send_json(401, {'error': 'Unauthorized'})
                return
            with db() as c:
                rows = c.execute('SELECT id, name, phone FROM users WHERE id != ?', (user['id'],)).fetchall()
                self._send_json(200, {'users': [dict(r) for r in rows]})

        elif path == '/api/me':
            user = get_current_user(self)
            if not user:
                self._send_json(401, {'error': 'Unauthorized'})
                return
            self._send_json(200, {'user': user})

        elif path == '/api/messages':
            user = get_current_user(self)
            if not user:
                self._send_json(401, {'error': 'Unauthorized'})
                return
            query = parse_qs(parsed.query)
            peer_id = int(query.get('peer', [0])[0])
            with db() as c:
                rows = c.execute('''
                    SELECT * FROM messages
                    WHERE (sender_id = ? AND receiver_id = ?)
                       OR (sender_id = ? AND receiver_id = ?)
                    ORDER BY created_at DESC LIMIT 100
                ''', (user['id'], peer_id, peer_id, user['id'])).fetchall()
                self._send_json(200, {'messages': [dict(r) for r in reversed(rows)]})

        elif path == '/api/users_list':
            user = get_current_user(self)
            if not user:
                self._send_json(401, {'error': 'Unauthorized'})
                return
            with db() as c:
                rows = c.execute('SELECT id, name FROM users ORDER BY name').fetchall()
                self._send_json(200, {'users': [dict(r) for r in rows]})

        else:
            self._send_json(404, {'error': 'Not found'})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        content_length = int(self.headers.get('Content-Length', 0))
        if content_length > MAX_BODY:
            self._send_json(413, {'error': 'Payload too large'})
            return

        if path == '/api/register':
            try:
                body = json.loads(self.rfile.read(content_length))
                name = body.get('name', '').strip()
                phone = body.get('phone', '').strip()
                password = body.get('password', '')

                if not name or not phone or not password:
                    self._send_json(400, {'error': 'All fields required'})
                    return
                if len(password) < 6:
                    self._send_json(400, {'error': 'Password must be at least 6 characters'})

                with db() as c:
                    existing = c.execute('SELECT id FROM users WHERE phone = ?', (phone,)).fetchone()
                    if existing:
                        self._send_json(400, {'error': 'Phone already registered'
