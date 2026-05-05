import flask
import requests
import secrets
import time
import sqlite3
from flask import request, jsonify

app = flask.Flask(__name__)

# =========================
# INIT DB (PERSISTENCE)
# =========================
def init_db():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS keys (
        key TEXT PRIMARY KEY,
        created REAL,
        expire REAL,
        ip TEXT
    )
    """)

    conn.commit()
    conn.close()

init_db()

# =========================
# HOME
# =========================
@app.route("/")
def home():
    return jsonify({"status": "online", "service": "FULL PRO SAAS API"})

# =========================
# CREATE KEY (ADMIN)
# =========================
@app.route("/create_key")
def create_key():
    if request.args.get("admin") != "true":
        return jsonify({"status": "unauthorized"}), 403

    key = secrets.token_hex(10)

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute(
        "INSERT INTO keys VALUES (?, ?, ?, ?)",
        (key, time.time(), time.time() + 86400, None)
    )

    conn.commit()
    conn.close()

    return jsonify({"status": "success", "key": key})

# =========================
# VALIDATE KEY
# =========================
def valid_key(key):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT expire FROM keys WHERE key=?", (key,))
    row = c.fetchone()

    conn.close()

    if not row:
        return False

    return time.time() < row[0]

# =========================
# GET IP
# =========================
def get_ip(key):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT ip FROM keys WHERE key=?", (key,))
    row = c.fetchone()

    conn.close()

    return row[0] if row else None

# =========================
# BIND IP
# =========================
def bind_ip(key, ip):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("UPDATE keys SET ip=? WHERE key=?", (ip, key))

    conn.commit()
    conn.close()

# =========================
# RATE LIMIT
# =========================
rate_limit = {}

def check_rate(ip):
    now = time.time()

    if ip not in rate_limit:
        rate_limit[ip] = []

    rate_limit[ip] = [t for t in rate_limit[ip] if now - t < 60]

    if len(rate_limit[ip]) >= 20:
        return False

    rate_limit[ip].append(now)
    return True

# =========================
# SAFE GARENA CHECK
# =========================
def garena_check(access_token):
    try:
        url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
        res = requests.get(url, timeout=10)

        if res.status_code == 200:
            return res.json().get("open_id")

        return None
    except:
        return None

# =========================
# MAIN API
# =========================
@app.route("/get_token")
def get_token():
    ip = request.remote_addr

    if not check_rate(ip):
        return jsonify({"error": "rate limit exceeded"}), 429

    key = request.args.get("key")
    access_token = request.args.get("access_token")

    if not key or not access_token:
        return jsonify({"error": "missing params"}), 400

    if not valid_key(key):
        return jsonify({"status": "invalid key"}), 403

    # IP bind (first use lock)
    saved_ip = get_ip(key)
    if saved_ip is None:
        bind_ip(key, ip)
    elif saved_ip != ip:
        return jsonify({"status": "ip not allowed"}), 403

    # GARENA CHECK
    open_id = garena_check(access_token)

    if not open_id:
        return jsonify({"status": "invalid access token"}), 403

    return jsonify({
        "status": "success",
        "open_id": open_id,
        "token": f"pro_{open_id[:6]}_{int(time.time())}"
    })

# =========================
# RUN
# =========================
if __name__ == "__main__":
    app.run()