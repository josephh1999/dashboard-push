import os, json, time
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from py_vapid import Vapid
from pywebpush import webpush, WebPushException

NOTIFY_SECRET = os.environ.get("NOTIFY_SECRET", "")
vapid = Vapid()
vapid.generate_keys()
from py_vapid.utils import b64urlencode
_nums = vapid.public_key.public_numbers()
_point = b"\x04" + _nums.x.to_bytes(32, "big") + _nums.y.to_bytes(32, "big")
PUBKEY = b64urlencode(_point)
if isinstance(PUBKEY, bytes):
    PUBKEY = PUBKEY.decode()
subs = {}  # endpoint -> subscription dict (in-memory; page re-subscribes on every open)
LAST = {"error": None, "at": None}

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
                    vapid_claims={"sub": "mailto:Jalyazidiie@gmail.com"}, ttl=3600)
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
    return {"ok": true, "sent": sent, "removed": len(gone), "subs": len(subs), "last_error": LAST}
