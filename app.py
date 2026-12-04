#!/usr/bin/env python3
"""
BGMI ID Info API  (Rooter shop /validate endpoint, guest-token first)

  /api/bgmi?uid=<UID>             -> {"success":true,"username":...}
  /api/bgmi?uid=<UID>&debug=1&key=<DEBUG_KEY>   -> + step-by-step trace
  /api/debug?uid=<UID>&key=<DEBUG_KEY>          -> trace + env + connectivity
  /health

Flow
  1. Rooter shop page se guest token (cookie `user_auth`) lo
  2. POST https://shop.rooter.io/v1/users/games/BGMI/validate
  3. Guest token reject ho (401/403) to ek baar fresh guest token,
     phir (agar set ho) ROOTER_TOKEN (logged-in account) pe fallback

Env vars (Vercel > Settings > Environment Variables)
  DEBUG_KEY      -> debug endpoints is key ke bina band rahenge (set karna zaroori)
  ROOTER_TOKEN   -> OPTIONAL static fallback. accessToken ya poori user_auth cookie value\n  TOKEN_ADMIN_KEY -> Required secret to access /token and /auth/* management endpoints\n  ROOTER_AUTHORIZATION / ROOTER_SMS_TOKEN -> OTP login app credentials from authorized config\n  UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN -> persistent token storage on Vercel\n  ROOTER_REFRESH_URL -> OPTIONAL only after verifying provider refresh endpoint and payload
  DEVICE_ID      -> OPTIONAL, fixed UUID. Na ho to ek random UUID per instance
  PRODUCT_ID / SELLER_ID / VARIATION_ID -> OPTIONAL, defaults neeche hain
  LOG_LEVEL      -> DEBUG / INFO / WARNING
"""

import base64
import json
import logging
import os
import re
import sys
import time
import traceback
import uuid
import threading
from urllib.parse import unquote

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("bgmi-api")

# ---------- Config ----------
CACHE_TTL = 300
USER_CACHE = {}          # uid -> {"data":..., "timestamp":...}
GUEST = {}               # {"token":..., "expires_at":..., "client_id":...}

SHOP_HOME = "https://shop.rooter.gg/product/bgmi-uc-purchase"
ORIGIN = "https://shop.rooter.gg"
REFERER = "https://shop.rooter.gg/"
VALIDATE_URL = "https://shop.rooter.io/v1/users/games/BGMI/validate"

# BGMI UC product ke IDs (HAR se). Product badle to env var se override karo.
PRODUCT_ID = os.environ.get("PRODUCT_ID", '68b68cd040686941011133fd')
SELLER_ID = os.environ.get("SELLER_ID", '698af79cc2a96d9900a07b15')
VARIATION_ID = os.environ.get("VARIATION_ID", '6a2786b0daa39ecce9c6f1d4')

# Captured demo/test account credentials from the user's HAR.
# This is intentionally a code-level fallback as requested; replace it when expired.
CAPTURED_ROOTER_TOKEN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjIxMDUyMTk1OTEsInNJZCI6ImY1YTc3NjJjLTI2MTUtNDVhNy1iZjczLWQyY2VlMGU4NWNhOCIsInJvbGVzIjpbXSwiZGV2aWNlIjoid2ViIiwic2ZDcmVhdGVkQXQiOjE3OTU0MzMzMDgsImlzVmVyaWZpZWQiOnRydWUsInVzZXJSb2xlcyI6e30sImlhdCI6MTc5NjQwNDUxOCwiZXhwIjoxODAwMjkyNTE4fQ.B6gnTeFkrwV4lkPR-ww2LH-0YoWGof8B0gYNzH3ar5M'
CAPTURED_CLIENT_ID = '6fb8b920-e4d5-11f1-a8d6-5378dcffd5bd'
CAPTURED_DEVICE_ID = '477ab490-f006-11f1-8564-13f4587c9f6f'

DEBUG_KEY = os.environ.get("DEBUG_KEY")

TOKEN_ADMIN_KEY = os.environ.get("TOKEN_ADMIN_KEY", "")
ROOTER_AUTHORIZATION = os.environ.get("ROOTER_AUTHORIZATION", "").strip()
ROOTER_SMS_TOKEN = os.environ.get("ROOTER_SMS_TOKEN", "").strip()
UPSTASH_URL = os.environ.get("UPSTASH_REDIS_REST_URL", "").rstrip("/")
UPSTASH_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
TOKEN_KEY = os.environ.get("ROOTER_TOKEN_STORE_KEY", "bgmi:rooter:auth")
TOKEN_LOCK = threading.Lock()
TOKEN_MEMORY = {}

def _redis_command(*parts):
    if not (UPSTASH_URL and UPSTASH_TOKEN):
        return None
    try:
        r = requests.post(UPSTASH_URL, json=list(parts),
            headers={"Authorization": f"Bearer {UPSTASH_TOKEN}"}, timeout=8)
        r.raise_for_status()
        return r.json().get("result")
    except Exception as exc:
        log.warning("Token store unavailable: %s", type(exc).__name__)
        return None

def save_auth_tokens(payload):
    record = {
        "accessToken": payload.get("accessToken"),
        "refreshToken": payload.get("refreshToken"),
        "atExp": payload.get("atExp"),
        "rtExp": payload.get("rtExp"),
        "savedAt": int(time.time()),
        "tokenType": payload.get("tokenType", "Bearer"),
    }
    if not record["accessToken"]:
        raise ValueError("Login response mein accessToken missing hai")
    encoded = json.dumps(record, separators=(",", ":"))
    with TOKEN_LOCK:
        TOKEN_MEMORY.update(record)
    _redis_command("SET", TOKEN_KEY, encoded)
    return record

def load_auth_tokens():
    raw = _redis_command("GET", TOKEN_KEY)
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
            if data.get("accessToken"):
                with TOKEN_LOCK:
                    TOKEN_MEMORY.update(data)
                return data
        except Exception:
            pass
    with TOKEN_LOCK:
        if TOKEN_MEMORY.get("accessToken"):
            return dict(TOKEN_MEMORY)
    # Backward-compatible static token from deployment environment.
    raw_token = (os.environ.get("ROOTER_TOKEN") or CAPTURED_ROOTER_TOKEN or "").strip()
    if raw_token:
        if raw_token.startswith(("{", "%7B", "%7b")):
            raw_token = _token_from_cookie_value(raw_token) or ""
        if raw_token:
            claims = jwt_claims(raw_token)
            return {"accessToken": raw_token, "refreshToken": None,
                    "atExp": claims.get("exp"), "rtExp": None,
                    "tokenType": "Bearer", "savedAt": None}
    return {}

def token_status():
    data = load_auth_tokens()
    now = int(time.time())
    exp = data.get("atExp")
    if not exp and data.get("accessToken"):
        exp = jwt_claims(data["accessToken"]).get("exp")
    remaining = int(exp - now) if isinstance(exp, (int, float)) else None
    r_exp = data.get("rtExp")
    return {
        "configured": bool(data.get("accessToken")),
        "access_token_expiry": int(exp) if exp else None,
        "access_token_expires_in_seconds": remaining,
        "access_token_valid": (remaining > 0) if remaining is not None else None,
        "refresh_token_expiry": int(r_exp) if r_exp else None,
        "refresh_token_expires_in_seconds": int(r_exp-now) if r_exp else None,
        "refresh_token_available": bool(data.get("refreshToken")),
        "persistent_store": bool(UPSTASH_URL and UPSTASH_TOKEN),
    }

def admin_authorized():
    supplied = request.headers.get("X-Admin-Key") or request.args.get("key") or ""
    return bool(TOKEN_ADMIN_KEY) and supplied == TOKEN_ADMIN_KEY

def maybe_refresh_account_token():
    data = load_auth_tokens()
    token = data.get("accessToken")
    if not token:
        return None
    exp = data.get("atExp") or jwt_claims(token).get("exp")
    # Refresh only when near expiry and only if operator configures the
    # provider's verified refresh URL. No undocumented endpoint is assumed.
    if not exp or exp - time.time() > 180:
        return token
    refresh_url = os.environ.get("ROOTER_REFRESH_URL", "").strip()
    refresh_token = data.get("refreshToken")
    if not (refresh_url and refresh_token):
        return token if exp > time.time() else None
    try:
        template = os.environ.get("ROOTER_REFRESH_PAYLOAD", '{"refreshToken":"{refreshToken}"}')
        payload = json.loads(template.replace("{refreshToken}", refresh_token))
        headers = {"Content-Type": "application/json"}
        if ROOTER_AUTHORIZATION:
            headers["Authorization"] = ROOTER_AUTHORIZATION
        r = requests.post(refresh_url, json=payload, headers=headers, timeout=12)
        r.raise_for_status()
        fresh = r.json()
        if fresh.get("accessToken"):
            merged = dict(data)
            merged.update(fresh)
            save_auth_tokens(merged)
            return fresh["accessToken"]
    except Exception as exc:
        log.warning("Configured token refresh failed: %s", type(exc).__name__)
    return token if exp > time.time() else None
DEVICE_ID = os.environ.get("DEVICE_ID") or CAPTURED_DEVICE_ID or str(uuid.uuid1())

UA = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36")


# ======================================================================
# Helpers
# ======================================================================
def snippet(text, n=300):
    if text is None:
        return None
    text = str(text).replace("\n", " ").replace("\r", " ")
    return text[:n] + ("…" if len(text) > n else "")


def mask(token):
    if not token:
        return None
    return f"{token[:6]}…{token[-4:]} (len={len(token)})"


def jwt_claims(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def jwt_info(token):
    c = jwt_claims(token)
    if not c:
        return {"error": "JWT parse nahi hua"}
    now = time.time()
    out = {"verified_user": c.get("isVerified")}
    if "exp" in c:
        out["exp_in_s"] = int(c["exp"] - now)
    return out


def looks_blocked(resp):
    body = (resp.text or "")[:2000].lower()
    hints = []
    if resp.status_code in (403, 429, 503):
        hints.append(f"HTTP {resp.status_code}")
    if "cloudflare" in body or "cf-ray" in {k.lower() for k in resp.headers}:
        hints.append("cloudflare")
    if "captcha" in body or "just a moment" in body or "attention required" in body:
        hints.append("captcha/challenge page")
    return hints


class Trace:
    """Har step ka record, taaki pata chale kaha toota."""

    def __init__(self):
        self.steps = []
        self.t0 = time.time()

    def add(self, step, ok, **info):
        entry = {"step": step, "ok": ok, "t_ms": int((time.time() - self.t0) * 1000)}
        entry.update({k: v for k, v in info.items() if v is not None})
        self.steps.append(entry)
        log.log(logging.INFO if ok else logging.WARNING, "[%s] ok=%s %s",
                step, ok, json.dumps(info, default=str)[:500])

    def first_failure(self):
        return next((s for s in self.steps if not s["ok"]), None)

    def to_dict(self):
        fail = self.first_failure()
        return {
            "total_ms": int((time.time() - self.t0) * 1000),
            "first_failure": {"step": fail["step"], "error": fail.get("error")} if fail else None,
            "steps": self.steps,
        }


# ======================================================================
# Tokens
# ======================================================================
def _token_from_cookie_value(raw):
    try:
        data = json.loads(unquote(raw))
        if isinstance(data, dict):
            return data.get("accessToken")
    except Exception:
        pass
    return None


def get_guest_token(trace, force=False):
    """Shop page kholo, `user_auth` cookie me guest accessToken milta hai."""
    now = time.time()
    if not force and GUEST.get("token") and GUEST["expires_at"] > now:
        trace.add("guest.cache", True, token=mask(GUEST["token"]),
                  expires_in_s=int(GUEST["expires_at"] - now))
        return GUEST["token"], GUEST.get("client_id")

    session = requests.Session()
    try:
        resp = session.get(SHOP_HOME, headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }, timeout=10)
        blocked = looks_blocked(resp)
        raw = session.cookies.get("user_auth")
        token = _token_from_cookie_value(raw) if raw else None
        client_id = session.cookies.get("client_id")
        ok = resp.status_code == 200 and bool(token)
        trace.add("guest.fetch", ok, status=resp.status_code,
                  cookies=sorted(session.cookies.keys()),
                  blocked_hints=blocked or None,
                  token=mask(token), jwt=jwt_info(token) if token else None,
                  error=None if ok else "user_auth cookie/accessToken nahi mila "
                                        "(IP block ya site ne guest cookie dena band kiya)")
        if not token:
            return None, None
        ttl = 600
        exp_in = jwt_info(token).get("exp_in_s")
        if isinstance(exp_in, int):
            ttl = max(0, min(ttl, exp_in - 60))
        GUEST.update({"token": token, "client_id": client_id, "expires_at": now + ttl})
        return token, client_id
    except Exception as e:
        trace.add("guest.exception", False, error=f"{type(e).__name__}: {e}")
        return None, None


def get_account_token(trace):
    """Use OTP-managed token or deployment-configured ROOTER_TOKEN."""
    raw = maybe_refresh_account_token()
    if not raw:
        trace.add("account.token", False, error="Account token missing or expired")
        return None
    info = jwt_info(raw)
    trace.add("account.token", True, token=mask(raw), jwt=info)
    return raw


# ======================================================================
# Validate (username lookup)
# ======================================================================
def api_error(resp):
    try:
        j = resp.json()
        return snippet(json.dumps(j), 250)
    except Exception:
        return f"HTTP {resp.status_code}: {snippet(resp.text, 150)}"


def call_validate(uid, token, client_id, label, trace):
    """Return (state, username).  state: ok | invalid_player | auth_failed | error"""
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
        "device-type": "web",
        "device-category": "mobile",
        "app-version": "1.0.0",
        "device-id": DEVICE_ID,
        "x-s-country-code": "IN",
        "country-code": "IN",
        "x-language-code": "en",
        "User-Agent": UA,
        "Origin": ORIGIN,
        "Referer": REFERER,
    }
    if client_id or CAPTURED_CLIENT_ID:
        headers["x-client-id"] = client_id or CAPTURED_CLIENT_ID
    body = {"playerId": uid, "productId": PRODUCT_ID,
            "sellerId": SELLER_ID, "variationId": VARIATION_ID}

    def post():
        return requests.post(VALIDATE_URL, headers=headers, json=body, timeout=15)

    try:
        resp = post()
        if resp.status_code >= 500:  # upstream hiccup, ek retry
            trace.add(f"validate.{label}.upstream_error", False,
                      status=resp.status_code, error=api_error(resp))
            time.sleep(1.5)
            resp = post()

        blocked = looks_blocked(resp)
        if resp.status_code in (401, 403):
            trace.add(f"validate.{label}", False, status=resp.status_code,
                      blocked_hints=blocked or None, error=api_error(resp))
            return "auth_failed", None
        if resp.status_code not in (200, 201):
            trace.add(f"validate.{label}", False, status=resp.status_code,
                      blocked_hints=blocked or None, error=api_error(resp))
            return "error", None

        try:
            data = resp.json()
        except Exception as e:
            trace.add(f"validate.{label}", False, status=resp.status_code,
                      error=f"JSON nahi hai: {e}", body_preview=snippet(resp.text))
            return "error", None

        if data.get("isValid") and data.get("username"):
            trace.add(f"validate.{label}", True, status=resp.status_code,
                      username=data["username"])
            return "ok", data["username"]

        trace.add(f"validate.{label}", False, status=resp.status_code,
                  error="isValid=false (player ID galat/nahi mila)",
                  raw=snippet(json.dumps(data), 300))
        return "invalid_player", None
    except Exception as e:
        trace.add(f"validate.{label}.exception", False, error=f"{type(e).__name__}: {e}")
        return "error", None


def fetch_username(uid, trace):
    """Return (username, state)."""
    # 1) guest token
    token, client_id = get_guest_token(trace)
    if token:
        state, username = call_validate(uid, token, client_id, "guest", trace)
        if state in ("ok", "invalid_player"):
            return username, state
        if state == "auth_failed":
            # cache ka token purana ho sakta hai, ek baar fresh lo
            token, client_id = get_guest_token(trace, force=True)
            if token:
                state, username = call_validate(uid, token, client_id, "guest_fresh", trace)
                if state in ("ok", "invalid_player"):
                    return username, state

    # 2) logged-in account fallback (optional)
    acct = get_account_token(trace)
    if acct:
        trace.add("fallback.account", True, note="guest fail, ROOTER_TOKEN try ho raha hai")
        state, username = call_validate(uid, acct, client_id if token else None, "account", trace)
        return username, state

    return None, "error"


# ======================================================================
# Player info
# ======================================================================
def get_player_info(uid, trace, use_cache=True):
    now = time.time()
    if use_cache and uid in USER_CACHE and now - USER_CACHE[uid]["timestamp"] < CACHE_TTL:
        trace.add("cache.hit", True, uid=uid)
        return USER_CACHE[uid]["data"], 200
    trace.add("cache.miss", True, uid=uid)

    username, state = fetch_username(uid, trace)

    if username:
        result = {"success": True, "username": username, "uid": uid,
                  "server": "BGMI", "region": "India"}
        USER_CACHE[uid] = {"data": result, "timestamp": now}
        return result, 200

    if state == "invalid_player":
        return {"success": False, "uid": uid, "error": "Player ID invalid ya nahi mila"}, 404

    fail = trace.first_failure()
    return {
        "success": False,
        "uid": uid,
        "error": "Username fetch nahi ho paya",
        "reason": fail.get("error") if fail else "unknown",
        "failed_step": fail["step"] if fail else None,
        "hint": "Debug ke liye &debug=1&key=<DEBUG_KEY> lagao",
    }, 502


# ======================================================================
# Debug access (DEBUG_KEY set na ho to debug band)
# ======================================================================
def debug_allowed():
    return bool(DEBUG_KEY) and request.args.get("key") == DEBUG_KEY


def check_host(url):
    t = time.time()
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=8)
        return {"url": url, "reachable": True, "status": r.status_code,
                "ms": int((time.time() - t) * 1000),
                "blocked_hints": looks_blocked(r) or None}
    except Exception as e:
        return {"url": url, "reachable": False, "ms": int((time.time() - t) * 1000),
                "error": f"{type(e).__name__}: {e}"}


# ======================================================================
# Routes
# ======================================================================
@app.route("/")
def home():
    return jsonify({"service": "BGMI ID Info API",
                    "endpoint": "/api/bgmi?uid=<UID>",
                    "example": "/api/bgmi?uid=5120321397"})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "time": int(time.time())})


@app.route("/api/bgmi", methods=["GET"])
def bgmi_info():
    uid = (request.args.get("uid") or "").strip()
    if not uid:
        return jsonify({"success": False, "error": "Missing 'uid' parameter"}), 400
    if not uid.isdigit() or len(uid) > 15:
        return jsonify({"success": False, "error": "UID must be numeric"}), 400

    want_debug = request.args.get("debug") in ("1", "true", "yes")
    if want_debug and not debug_allowed():
        return jsonify({"success": False, "error": "Debug band hai ya key galat hai"}), 403

    trace = Trace()
    data, status = get_player_info(uid, trace, use_cache=not want_debug)
    if want_debug:
        data = dict(data)
        data["debug"] = trace.to_dict()
    return jsonify(data), status


@app.route("/api/debug", methods=["GET"])
def debug_endpoint():
    if not debug_allowed():
        return jsonify({"success": False, "error": "Debug band hai ya key galat hai"}), 403

    uid = request.args.get("uid", "5120321397")
    if not uid.isdigit():
        return jsonify({"success": False, "error": "UID must be numeric"}), 400

    trace = Trace()
    result, _ = get_player_info(uid, trace, use_cache=False)
    return jsonify({
        "uid": uid,
        "result": result,
        "trace": trace.to_dict(),
        "environment": {
            "python": sys.version.split()[0],
            "vercel": bool(os.environ.get("VERCEL")),
            "vercel_region": os.environ.get("VERCEL_REGION"),
            "requests": requests.__version__,
            "account_fallback_set": bool(load_auth_tokens().get("accessToken")),
            "token_status": token_status(),
            "device_id_fixed": bool(os.environ.get("DEVICE_ID")),
        },
        "cache": {
            "guest_token": mask(GUEST.get("token")),
            "guest_expires_in_s": max(0, int(GUEST.get("expires_at", 0) - time.time())),
            "users_cached": len(USER_CACHE),
        },
        "connectivity": [
            check_host("https://shop.rooter.gg/"),
            check_host("https://shop.rooter.io/"),
        ],
    }), 200



@app.route("/token", methods=["GET"])
def token_page():
    # UI never prints or returns the stored token.
    return """<!doctype html><html><head><meta name=viewport content='width=device-width,initial-scale=1'>
    <title>BGMI Token Manager</title><style>
    body{font:16px Arial;background:#10131b;color:#eee;max-width:520px;margin:35px auto;padding:18px}
    input,button{box-sizing:border-box;width:100%;padding:13px;margin:8px 0;border-radius:8px;border:1px solid #394052;background:#1b2230;color:#fff}
    button{background:#2878e8;border:0;font-weight:bold}pre{white-space:pre-wrap;background:#1b2230;padding:12px;border-radius:8px}
    </style></head><body><h2>BGMI Account Token Manager</h2>
    <p>Admin key, mobile number aur OTP enter karke token update karein.</p>
    <input id=k type=password placeholder='Admin key'>
    <input id=n placeholder='Mobile number (10 digits)' inputmode=numeric>
    <button onclick='sendOtp()'>Send OTP</button>
    <input id=o placeholder='OTP' inputmode=numeric>
    <input id=t placeholder='OTP transaction ID (auto-filled)'>
    <button onclick='verifyOtp()'>Verify OTP & Save Token</button>
    <button onclick='status()'>Check Token Status</button><pre id=r>Ready</pre>
    <script>
    async function call(path,body){let key=document.getElementById('k').value;
      let r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Admin-Key':key},body:JSON.stringify(body||{})});
      let j=await r.json();document.getElementById('r').textContent=JSON.stringify(j,null,2);return j;}
    async function sendOtp(){let n=document.getElementById('n').value.replace(/\\D/g,'');
      let j=await call('/auth/request-otp',{mobile:n});if(j.otpTxnId)document.getElementById('t').value=j.otpTxnId;}
    async function verifyOtp(){await call('/auth/verify-otp',{mobile:document.getElementById('n').value.replace(/\\D/g,''),otp:document.getElementById('o').value,otpTxnId:document.getElementById('t').value});}
    async function status(){let key=document.getElementById('k').value;let r=await fetch('/auth/status',{headers:{'X-Admin-Key':key}});document.getElementById('r').textContent=JSON.stringify(await r.json(),null,2);}
    </script></body></html>"""

@app.route("/auth/request-otp", methods=["POST"])
def request_otp():
    if not admin_authorized():
        return jsonify({"success": False, "error": "Admin authorization required"}), 401
    if not ROOTER_AUTHORIZATION or not ROOTER_SMS_TOKEN:
        return jsonify({"success": False, "error": "Deployment env mein ROOTER_AUTHORIZATION aur ROOTER_SMS_TOKEN configure karein"}), 503
    body = request.get_json(silent=True) or {}
    mobile = re.sub(r"\D", "", str(body.get("mobile", "")))
    if len(mobile) != 10:
        return jsonify({"success": False, "error": "10-digit Indian mobile number required"}), 400
    try:
        r = requests.post("https://auth.rooter.io/auth/otp",
            headers={"Authorization": ROOTER_AUTHORIZATION, "Content-Type": "application/json",
                     "Origin": ORIGIN, "Referer": REFERER, "User-Agent": UA},
            json={"countryCode": "IN", "mobile": "+91" + mobile, "smsToken": ROOTER_SMS_TOKEN},
            timeout=15)
        try: data = r.json()
        except Exception: data = {"message": snippet(r.text)}
        if r.status_code != 200 or not data.get("otpTxnId"):
            return jsonify({"success": False, "upstream_status": r.status_code, "response": data}), 502
        return jsonify({"success": True, "message": "OTP request sent", "otpTxnId": str(data["otpTxnId"])})
    except requests.RequestException as exc:
        return jsonify({"success": False, "error": f"OTP service connection failed: {type(exc).__name__}"}), 502

@app.route("/auth/verify-otp", methods=["POST"])
def verify_otp():
    if not admin_authorized():
        return jsonify({"success": False, "error": "Admin authorization required"}), 401
    if not ROOTER_AUTHORIZATION:
        return jsonify({"success": False, "error": "ROOTER_AUTHORIZATION configure nahi hai"}), 503
    body = request.get_json(silent=True) or {}
    mobile = re.sub(r"\D", "", str(body.get("mobile", "")))
    otp = re.sub(r"\D", "", str(body.get("otp", "")))
    txn = str(body.get("otpTxnId", "")).strip()
    if len(mobile) != 10 or not (4 <= len(otp) <= 8) or not txn:
        return jsonify({"success": False, "error": "Valid mobile, OTP and otpTxnId required"}), 400
    payload = {"countryCode": "IN", "locale": "en", "mobile": "+91" + mobile,
               "otp": otp, "otpTxnId": int(txn) if txn.isdigit() else txn, "pushId": "webPushId",
               "thirdPartyCampaign": json.dumps({"campaign":"","source":"google-play","medium":"organic"})}
    try:
        r = requests.post("https://auth.rooter.io/auth/login",
            headers={"Authorization": ROOTER_AUTHORIZATION, "Content-Type": "application/json",
                     "Origin": ORIGIN, "Referer": REFERER, "User-Agent": UA},
            json=payload, timeout=15)
        try: data = r.json()
        except Exception: data = {"message": snippet(r.text)}
        if r.status_code != 200 or not data.get("accessToken"):
            return jsonify({"success": False, "upstream_status": r.status_code, "response": data}), 401
        saved = save_auth_tokens(data)
        return jsonify({"success": True, "message": "Account token updated",
            "token_expiry": token_status(), "refresh_token_saved": bool(saved.get("refreshToken")),
            "storage": "Upstash Redis" if UPSTASH_URL and UPSTASH_TOKEN else "temporary instance memory"})
    except requests.RequestException as exc:
        return jsonify({"success": False, "error": f"Login service connection failed: {type(exc).__name__}"}), 502

@app.route("/auth/status", methods=["GET"])
def auth_status():
    if not admin_authorized():
        return jsonify({"success": False, "error": "Admin authorization required"}), 401
    return jsonify({"success": True, "token": token_status()})

@app.errorhandler(Exception)
def handle_exception(e):
    log.exception("Unhandled error")
    body = {"success": False, "error": f"{type(e).__name__}: {e}"}
    if request.args.get("debug") in ("1", "true", "yes") and debug_allowed():
        body["traceback"] = traceback.format_exc()
    return jsonify(body), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    app.run(host="0.0.0.0", port=port, debug=False)
