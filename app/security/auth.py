import os
from fastapi import Request, HTTPException

# /health is always open (the k8s probes call it). API_KEY_EXEMPT_PATHS adds
# exact paths for a caller that cannot send the key yet, comma separated.
EXEMPT_PATHS = {"/health"} | {
    p.strip() for p in os.getenv("API_KEY_EXEMPT_PATHS", "").split(",") if p.strip()
}

API_KEY_HEADER = os.getenv("API_KEY_HEADER", "X-API-Key")
# The docs pages are not app routes, so this check never sees them; app/main.py
# serves them under auth only when this is set.
ALLOW_UNAUTH_DOCS = os.getenv("ALLOW_UNAUTH_DOCS", "false").lower() in ("true", "1", "yes")

raw_keys = os.getenv("API_KEYS", "").strip()
API_KEYS = {k.strip() for k in raw_keys.split(",") if k.strip()}

def require_api_key(request: Request):
    path = request.url.path
    if path in EXEMPT_PATHS:
        return
    if not API_KEYS:
        raise HTTPException(status_code=403, detail="API key auth enabled but no keys configured")
    provided = request.headers.get(API_KEY_HEADER)
    if not provided:
        raise HTTPException(status_code=401, detail="Missing API key header")
    if provided not in API_KEYS:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return
