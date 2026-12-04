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
ENTRY_KEY = os.environ.get("ENTRY_KEY", "")
OWNER_KEY = os.environ.get("OWNER_KEY", "")
GH_TOKEN = os.environ.get("GH_TOKEN", "")
GH_REPO = "josephh1999/dashboard-push"
GH_FILE = "subs.json"
GH_ENTRIES = "entries.json"
GH_EVENTS = "events.json"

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

entries = []  # dashboard data entries (persisted to GitHub entries.json)

def gh_get_file(name):
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/contents/%s" % (GH_REPO, name),
        headers=gh_headers())
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

def gh_put_file(name, obj, message):
    sha = None
    try:
        sha = gh_get_file(name).get("sha")
    except Exception:
        sha = None
    body = {"message": message,
            "content": base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode()}
    if sha:
        body["sha"] = sha
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/contents/%s" % (GH_REPO, name),
        data=json.dumps(body).encode(), headers=gh_headers(), method="PUT")
    with urllib.request.urlopen(req, timeout=20) as r:
        r.read()

def load_entries():
    if not GH_TOKEN:
        return
    try:
        data = gh_get_file(GH_ENTRIES)
        raw = base64.b64decode(data["content"]).decode()
        entries.extend(json.loads(raw))
    except Exception as e:
        LAST["error"] = "load_entries: %s: %s" % (type(e).__name__, e)
        LAST["at"] = int(time.time())

def save_entries():
    if not GH_TOKEN:
        return
    try:
        gh_put_file(GH_ENTRIES, entries, "update entries")
    except Exception as e:
        LAST["error"] = "save_entries: %s: %s" % (type(e).__name__, e)
        LAST["at"] = int(time.time())

load_entries()

events = []  # activity feed: every add/edit/delete across the dashboards

def load_events():
    if not GH_TOKEN:
        return
    try:
        data = gh_get_file(GH_EVENTS)
        raw = base64.b64decode(data["content"]).decode()
        events.extend(json.loads(raw))
    except Exception as e:
        LAST["error"] = "load_events: %s: %s" % (type(e).__name__, e)
        LAST["at"] = int(time.time())

def save_events():
    if not GH_TOKEN:
        return
    try:
        gh_put_file(GH_EVENTS, events, "update events")
    except Exception as e:
        LAST["error"] = "save_events: %s: %s" % (type(e).__name__, e)
        LAST["at"] = int(time.time())

load_events()

def now_ny():
    from datetime import datetime
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo("America/New_York"))
    except Exception:
        return datetime.now()

def log_event(kind, entry, actor):
    now = now_ny()
    events.append({"id": "v%d" % int(time.time() * 1000),
                   "kind": kind,
                   "entry_id": entry.get("id", ""),
                   "title": entry.get("title", "") or (entry.get("text", "")[:40]),
                   "text": entry.get("text", ""),
                   "account": entry.get("account", ""),
                   "section": entry.get("section", ""),
                   "by": actor,
                   "date": now.strftime("%Y-%m-%d"),
                   "time": now.strftime("%H:%M")})
    save_events()

app = FastAPI(telemetry={"tracing": False, "metrics": False, "logs": False})
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.get("/")
def root():
    return {"ok": True, "service": "dashboard-push", "subs": len(subs), "last_error": LAST}

@app.get("/vapid-public-key")
def pubkey():
    return {"key": PUBKEY}

@app.get("/whoami")
def whoami(x_owner_key: str = Header(default=""), x_entry_key: str = Header(default="")):
    if OWNER_KEY and x_owner_key == OWNER_KEY:
        return {"ok": True, "role": "owner"}
    if ENTRY_KEY and x_entry_key == ENTRY_KEY:
        return {"ok": True, "role": "instinct"}
    raise HTTPException(401, "bad key")

@app.post("/subscribe")
async def subscribe(req: Request):
    data = await req.json()
    ep = data.get("endpoint")
    if not ep:
        raise HTTPException(400, "no endpoint")
    subs[ep] = data
    save_subs()
    return {"ok": True, "subs": len(subs)}

@app.get("/entries")
def get_entries():
    return {"ok": True, "entries": entries}

@app.post("/entries")
async def post_entry(req: Request, x_entry_key: str = Header(default=""), x_owner_key: str = Header(default="")):
    via_owner = bool(OWNER_KEY) and x_owner_key == OWNER_KEY
    if not via_owner and ENTRY_KEY and x_entry_key != ENTRY_KEY:
        raise HTTPException(403, "bad entry key")
    body = await req.json()
    text = (body.get("text") or "").strip()
    if not text and not via_owner:
        raise HTTPException(400, "empty text")
    from datetime import datetime
    try:
        from zoneinfo import ZoneInfo
        now = datetime.now(ZoneInfo("America/New_York"))
    except Exception:
        now = datetime.now()
    entry = {"id": "e%d" % int(time.time() * 1000),
             "account": body.get("account", ""),
             "section": body.get("section", ""),
             "title": (body.get("title") or "").strip(),
             "text": text,
             "by": (body.get("by") or "").strip(),
             "date": now.strftime("%Y-%m-%d"),
             "time": now.strftime("%H:%M")}
    entries.append(entry)
    save_entries()
    log_event("add", entry, entry["by"])
    return {"ok": True, "entry": entry, "count": len(entries)}

@app.get("/events")
def get_events():
    return {"ok": True, "events": events}

@app.post("/events")
async def post_event(req: Request, x_entry_key: str = Header(default=""), x_owner_key: str = Header(default="")):
    via_owner = bool(OWNER_KEY) and x_owner_key == OWNER_KEY
    if not via_owner and ENTRY_KEY and x_entry_key != ENTRY_KEY:
        raise HTTPException(403, "bad key")
    body = await req.json()
    entry = {"id": body.get("entry_id", ""),
             "title": (body.get("title") or "").strip(),
             "text": (body.get("text") or "").strip(),
             "account": body.get("account", ""),
             "section": body.get("section", "")}
    log_event((body.get("kind") or "note").strip(), entry, (body.get("by") or "").strip())
    return {"ok": True, "count": len(events)}

@app.put("/entries/{eid}")
async def put_entry(eid: str, req: Request, x_owner_key: str = Header(default="")):
    if OWNER_KEY and x_owner_key != OWNER_KEY:
        raise HTTPException(403, "bad owner key")
    for e in entries:
        if e["id"] == eid:
            body = await req.json()
            if "title" in body:
                e["title"] = (body.get("title") or "").strip()
            if "text" in body:
                e["text"] = (body.get("text") or "").strip()
            save_entries()
            log_event("edit", e, "Yousef")
            return {"ok": True, "entry": e}
    raise HTTPException(404, "not found")

@app.delete("/entries/{eid}")
def del_entry(eid: str, x_owner_key: str = Header(default="")):
    if OWNER_KEY and x_owner_key != OWNER_KEY:
        raise HTTPException(403, "bad owner key")
    for i, e in enumerate(entries):
        if e["id"] == eid:
            snapshot = dict(e)
            entries.pop(i)
            save_entries()
            log_event("delete", snapshot, "Yousef")
            return {"ok": True, "removed": eid, "count": len(entries)}
    raise HTTPException(404, "not found")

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
