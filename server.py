import re
import time
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from html import escape

app = FastAPI()

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Simple in-memory rate limit
request_log = {}

class SecurityRequest(BaseModel):
    userId: str
    input: str
    category: str

# --- Helper functions ---

def redact_pii(text):
    # Email
    text = re.sub(r"\b[\w\.-]+@[\w\.-]+\.\w+\b", "[REDACTED_EMAIL]", text)
    # Phone
    text = re.sub(r"\b\d{10}\b", "[REDACTED_PHONE]", text)
    return text

def contains_sql_injection(text):
    patterns = [
        r"(\bSELECT\b|\bINSERT\b|\bDELETE\b|\bUPDATE\b)",
        r"(--|;|\bDROP\b|\bUNION\b)"
    ]
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)

def contains_xss(text):
    return bool(re.search(r"<script.*?>.*?</script>", text, re.IGNORECASE))

def rate_limited(user):
    now = time.time()
    window = 60
    limit = 20

    user_requests = request_log.get(user, [])
    user_requests = [t for t in user_requests if now - t < window]

    if len(user_requests) >= limit:
        return True

    user_requests.append(now)
    request_log[user] = user_requests
    return False

# --- Endpoint ---

@app.post("/validate")
def validate(req: SecurityRequest):

    if rate_limited(req.userId):
        raise HTTPException(status_code=429, detail="Too many requests")

    original = req.input

    # XSS detection
    if contains_xss(original):
        return {
            "blocked": True,
            "reason": "XSS pattern detected",
            "sanitizedOutput": "",
            "confidence": 0.98
        }

    # SQL injection detection
    if contains_sql_injection(original):
        return {
            "blocked": True,
            "reason": "SQL injection pattern detected",
            "sanitizedOutput": "",
            "confidence": 0.95
        }

    # Redact PII
    sanitized = redact_pii(original)

    # Escape HTML safely
    sanitized = escape(sanitized)

    return {
        "blocked": False,
        "reason": "Input passed all security checks",
        "sanitizedOutput": sanitized,
        "confidence": 0.92
    }
