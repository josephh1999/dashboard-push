import os, json, time, base64
import urllib.request, urllib.error
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from py_vapid import Vapid
from py_vapid.utils import b64urlencode, b64urldecode
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from pywebpush import webpush, WebPushException

NOTIFY_SECRET = os.environ.get("NOTIFY_SECRET", "")
GH_TOKEN = os.environ.get("GH_TOKEN", "")
GH_REPO = "josephh1999/dashboard-push"
GH_FILE = "subs.json"

# --- VAPID keys: fixed via env (survive restarts); generated only as fallback ---
_priv_b64 = os.environ.get("VAPID_PRIVATE_B64", "")
if _priv_b64:
    _scalar = int.from_bytes(b64urldecode(_priv_b64.encode()), "big")
    _privkey = ec.derive_private_key(_scalar, ec.SECP256R1())
    vapid = Vapid(private_key=_privkey)
else:
    vapid = Vapid()
    vapid.generate_keys()
_nums = vapid.public_key.public_numbers()
_point = b"\x04" + _nums.x.to_bytes(32, "big") + _nums.y.to_bytes(32, "big")
PUBKEY = b64urlencode(_point)
if isinstance(PUBKEY, bytes):
    PUBKEY = PUBKEY.decode()

subs = {}  # endpoint -> subscription dict (persisted to GitHub subs.json)
LAST = {"error": None, "at": None}

def gh_headers():
    return {"Authorization": "Bearer " + GH_TOKEN, "Accept": "application/vnd.github+json",
            "Content-Type": "application/json", "User-Agent": "dashboard-push"}

def load_subs():
    if not GH_TOKEN:
        return
    try:
        req = urllib.request.Request(
            "https://api.github.com/repos/%s/contents/%s" % (GH_REPO, GH_FILE),
            headers=gh_headers())
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode())
        raw = base64.b64decode(data["content"]).decode()
        subs.update(json.loads(raw))
    except Exception as e:
        LAST["error"] = "load_subs: %s: %s" % (type(e).__name__, e)
        LAST["at"] = int(time.time())

def save_subs():
    if not GH_TOKEN:
        return
    try:
        sha = None
        try:
            req = urllib.request.Request(
                "https://api.github.com/repos/%s/contents/%s" % (GH_REPO, GH_FILE),
                headers=gh_headers())
            with urllib.request.urlopen(req, timeout=20) as r:
                sha = json.loads(r.read().decode()).get("sha")
        except Exception:
            sha = None
        body = {"message": "update subscriptions",
                "content": base64.b64encode(json.dumps(subs).encode()).decode()}
        if sha:
            body["sha"] = sha
        req = urllib.request.Request(
            "https://api.github.com/repos/%s/contents/%s" % (GH_REPO, GH_FILE),
            data=json.dumps(body).encode(), headers=gh_headers(), method="PUT")
        with urllib.request.urlopen(req, timeout=20) as r:
            r.read()
    except Exception as e:
        LAST["error"] = "save_subs: %s: %s" % (type(e).__name__, e)
        LAST["at"] = int(time.time())

load_subs()

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.get("/")
def root():
    return {"ok": True, "service": "dashboard-push", "subs": len(subs), "last_error": LAST}

@app.get("/vapid-public-key")
def pubkey():
    return {"key": PUBKEY}

@app.post("/subscribe")
async def subscribe(req: Request):
    data = await req.json()
    ep = data.get("endpoint")
    if not ep:
        raise HTTPException(400, "no endpoint")
    subs[ep] = data
    save_subs()
    return {"ok": True, "subs": len(subs)}

@app.post("/notify")
async def notify(req: Request, x_notify_secret: str = Header(default="")):
    if NOTIFY_SECRET and x_notify_secret != NOTIFY_SECRET:
        raise HTTPException(403, "bad secret")
    body = await req.json()
    payload = json.dumps({"title": body.get("title", "لوحة الحسابات"),
                          "body": body.get("body", ""),
                          "url": body.get("url", "https://alyazidi-accounts-dashboard.static.hf.space")})
    sent, gone = 0, []
    for ep, sub in list(subs.items()):
        try:
            webpush(subscription_info=sub, data=payload, vapid_private_key=vapid,
                    vapid_claims={"sub": "mailto:Jalyazidiie@gmail.com"}, ttl=86400,
                    headers={"Urgency": "high"})
            sent += 1
        except WebPushException as e:
            LAST["error"] = "WebPushException: %s (status %s)" % (e, getattr(e.response, "status_code", None))
            LAST["at"] = int(time.time())
            if e.response is not None and e.response.status_code in (404, 410):
                gone.append(ep)
        except Exception as e:
            LAST["error"] = "%s: %s" % (type(e).__name__, e)
            LAST["at"] = int(time.time())
    for ep in gone:
        subs.pop(ep, None)
    if gone:
        save_subs()
    return {"ok": True, "sent": sent, "removed": len(gone), "subs": len(subs), "last_error": LAST}
