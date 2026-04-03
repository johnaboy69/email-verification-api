# ================================
# IMPORTS
# ================================
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

import dns.resolver
import idna
import whois
import logging
import re
import time

from functools import lru_cache
from datetime import datetime
from email_validator import validate_email, EmailNotValidError

# ================================
# APP INIT
# ================================
app = FastAPI(title="Indian Email Verification API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # restrict later in production if needed
    allow_methods=["*"],
    allow_headers=["*"],
)

# ================================
# LOGGING
# ================================
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("app")

# ================================
# RATE LIMIT (NO REDIS)
# ================================
RATE_LIMIT = 10
request_log = {}

def rate_limiter(request: Request):
    ip = request.client.host
    now = time.time()

    if ip not in request_log:
        request_log[ip] = []

    # Keep last 60 seconds only + limit memory
    request_log[ip] = [t for t in request_log[ip] if now - t < 60][-RATE_LIMIT:]

    if len(request_log[ip]) >= RATE_LIMIT:
        logger.warning(f"Rate limit exceeded for IP: {ip}")
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    request_log[ip].append(now)

# ================================
# CONFIG DATA
# ================================
DISPOSABLE_DOMAINS = {
    "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "mailinator.com", "email4.in", "hi2.in", "mailed.in"
}

FREE_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com",
    "outlook.com", "icloud.com", "rediffmail.com", "zoho.com"
}

EDU_SUFFIXES = (".ac.in", ".edu.in", ".res.in")
GOV_SUFFIXES = (".gov.in", ".nic.in")

# ================================
# HELPERS
# ================================
def validate_email_format(email: str):
    try:
        valid = validate_email(email)
        return True, valid.email
    except EmailNotValidError:
        return False, email

@lru_cache(maxsize=1024)
def check_mx(domain: str):
    try:
        ascii_domain = idna.encode(domain).decode()
        dns.resolver.resolve(ascii_domain, 'MX', lifetime=3)
        return True
    except:
        return False

@lru_cache(maxsize=512)
def domain_age_days(domain: str):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            return (datetime.now() - creation).days
    except:
        return None

def get_provider(domain: str):
    if any(domain.endswith(s) for s in EDU_SUFFIXES):
        return "edu"
    elif any(domain.endswith(s) for s in GOV_SUFFIXES):
        return "government"
    elif domain in FREE_DOMAINS:
        return "free"
    return "corporate"

# ================================
# CORE LOGIC
# ================================
def process_verification(email: str = None, phone: str = None):

    # 🔐 INPUT VALIDATION
    if email and len(email) > 254:
        raise HTTPException(status_code=400, detail="Email too long")

    if phone and len(phone) > 15:
        raise HTTPException(status_code=400, detail="Phone too long")

    result = {
        "email": email,
        "phone": phone,
        "valid_format": False,
        "phone_valid": False,
        "is_disposable": False,
        "mx_valid": False,
        "provider_type": None,
        "risk_score": 0,
        "risk_level": "low",
        "fraud_probability": 0,
        "reasons": []
    }

    # EMAIL CHECK
    if email:
        valid, normalized = validate_email_format(email)
        result["valid_format"] = valid
        email = normalized

        if not valid:
            result["risk_score"] += 30
            result["reasons"].append("Invalid email format")

        domain = email.split("@")[-1].lower()

        if domain in DISPOSABLE_DOMAINS:
            result["is_disposable"] = True
            result["risk_score"] += 50
            result["reasons"].append("Disposable email domain")

        if check_mx(domain):
            result["mx_valid"] = True
        else:
            result["risk_score"] += 30
            result["reasons"].append("No MX records")

        provider = get_provider(domain)
        result["provider_type"] = provider

        if provider == "free":
            result["risk_score"] += 10
            result["reasons"].append("Free email provider")

        age = domain_age_days(domain)
        if age is not None and age < 180:
            result["risk_score"] += 20
            result["reasons"].append("New domain (possible fraud)")

        if domain.endswith(".in"):
            result["risk_score"] = max(0, result["risk_score"] - 5)

    # PHONE CHECK (India)
    if phone:
        phone = phone.replace("+91", "").strip()
        if re.match(r'^[6-9]\d{9}$', phone):
            result["phone_valid"] = True
        else:
            result["risk_score"] += 20
            result["reasons"].append("Invalid Indian phone number")

    # FINAL SCORE
    score = max(0, result["risk_score"])

    if score >= 70:
        result["risk_level"] = "high"
    elif score >= 30:
        result["risk_level"] = "medium"
    else:
        result["risk_level"] = "low"

    result["risk_score"] = score
    result["fraud_probability"] = round(min(1, score / 100), 2)

    return result

# ================================
# ROUTES
# ================================
@app.get("/verify")
async def verify(
    request: Request,
    email: str = None,
    phone: str = None
):
    rate_limiter(request)
    return JSONResponse(content=process_verification(email, phone))

@app.post("/verify/bulk")
async def bulk_verify(
    request: Request,
    emails: list[str]
):
    rate_limiter(request)
    return {"results": [process_verification(email=e) for e in emails]}

@app.get("/health")
async def health():
    return {"status": "ok"}

# ================================
# LOGGING MIDDLEWARE
# ================================
@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info(f"{request.method} {request.url} - {request.headers.get('user-agent')}")
    response = await call_next(request)
    return response

# ================================
# GLOBAL ERROR HANDLER
# ================================
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Error: {exc}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )