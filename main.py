from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import List, Optional
import re
import dns.resolver
import idna
from functools import lru_cache
import time
import whois

# ================================
# APP INIT
# ================================

app = FastAPI(
    title="Indian Email Verifier API",
    description="Advanced email & phone verification with fraud detection",
    version="1.2.0"
)

# ================================
# CONFIG
# ================================

RATE_LIMIT = 10
request_log = {}

# ================================
# MODELS
# ================================

class VerifyRequest(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None

# ================================
# DATA
# ================================

disposable_domains = {
    "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "mailinator.com", "email4.in", "hi2.in", "mailed.in"
}

free_domains = {
    "gmail.com", "yahoo.com", "hotmail.com",
    "outlook.com", "icloud.com", "rediffmail.com", "zoho.com"
}

risky_domains = {
    "spamdomain.com", "fraudmail.net"
}

edu_suffixes = (".ac.in", ".edu.in", ".res.in")
gov_suffixes = (".gov.in", ".nic.in")

email_regex = re.compile(r'^[\w\.-]+@[\w\.-]+\.\w+$')

# ================================
# HELPERS
# ================================

@lru_cache(maxsize=512)
def check_mx(domain):
    try:
        ascii_domain = idna.encode(domain).decode()
        dns.resolver.resolve(ascii_domain, 'MX')
        return True
    except:
        return False

def get_provider_type(domain):
    if any(domain.endswith(s) for s in edu_suffixes):
        return "edu"
    elif any(domain.endswith(s) for s in gov_suffixes):
        return "government"
    elif domain in free_domains:
        return "free"
    else:
        return "corporate"

def get_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        return int((time.time() - creation.timestamp()) // 86400)
    except:
        return None

def rate_limiter(request: Request):
    ip = request.client.host
    current_time = time.time()

    if ip not in request_log:
        request_log[ip] = []

    request_log[ip] = [t for t in request_log[ip] if current_time - t < 60]

    if len(request_log[ip]) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    request_log[ip].append(current_time)

def is_valid_phone(phone):
    return phone.isdigit() and len(phone) == 10

# ================================
# CORE LOGIC
# ================================

def process_verification(email: str = None, phone: str = None):

    # NULL INPUT
    if not email and not phone:
        return {
            "email": email,
            "phone": phone,
            "valid_format": False,
            "phone_valid": False,
            "is_disposable": False,
            "mx_valid": False,
            "provider_type": None,
            "domain_age_days": None,
            "domain_age_status": "unavailable",
            "domain_trust": None,
            "is_blacklisted": False,
            "risk_score": 100,
            "risk_level": "high",
            "fraud_probability": "100%",
            "confidence_score": "0%",
            "reasons": ["No input provided"]
        }

    result = {
        "email": email,
        "phone": phone,
        "valid_format": False,
        "phone_valid": False,
        "is_disposable": False,
        "mx_valid": False,
        "provider_type": None,
        "domain_age_days": None,
        "domain_age_status": None,
        "domain_trust": None,
        "is_blacklisted": False,
        "risk_score": 0,
        "risk_level": None,
        "fraud_probability": "",
        "confidence_score": "",
        "reasons": []
    }

    # ============================
    # EMAIL CHECK
    # ============================

    if email:
        email = email.strip()

        if not email_regex.match(email):
            return {
                **result,
                "risk_score": 100,
                "risk_level": "high",
                "fraud_probability": "100%",
                "confidence_score": "0%",
                "reasons": ["Invalid email format"]
            }

        result["valid_format"] = True
        domain = email.split("@")[-1].lower()

        if domain in disposable_domains:
            result["is_disposable"] = True
            result["risk_score"] += 70
            result["reasons"].append("Disposable email domain")

        if domain in risky_domains:
            result["is_blacklisted"] = True
            result["risk_score"] += 50
            result["reasons"].append("Blacklisted domain")

        if check_mx(domain):
            result["mx_valid"] = True
        else:
            result["risk_score"] += 30
            result["reasons"].append("No MX records")

        age = get_domain_age(domain)

        if age is None:
            result["domain_age_days"] = None
            result["domain_age_status"] = "unavailable"
            result["reasons"].append("Domain age unavailable")

            if not result["mx_valid"]:
                result["risk_score"] += 10
        else:
            result["domain_age_days"] = age
            result["domain_age_status"] = "available"

            if age > 2000:
                result["domain_trust"] = "high"
            elif age > 365:
                result["domain_trust"] = "medium"
            else:
                result["domain_trust"] = "low"

        provider = get_provider_type(domain)
        result["provider_type"] = provider

        if provider == "free":
            result["risk_score"] += 10
            result["reasons"].append("Free email provider")

        if domain.endswith(".in"):
            result["risk_score"] -= 5

    # ============================
    # PHONE CHECK
    # ============================

    if phone:
        if is_valid_phone(phone):
            result["phone_valid"] = True
        else:
            result["risk_score"] += 10
            result["reasons"].append("Invalid phone format")
    else:
        result["risk_score"] += 10
        result["reasons"].append("Phone number missing")

    # ============================
    # FINAL SCORING
    # ============================

    score = max(0, result["risk_score"])

    if score >= 60:
        result["risk_level"] = "high"
    elif score >= 25:
        result["risk_level"] = "medium"
    else:
        result["risk_level"] = "low"

    fraud_prob = round(score)
    confidence = 100 - fraud_prob

    result["risk_score"] = score
    result["fraud_probability"] = f"{fraud_prob}%"
    result["confidence_score"] = f"{confidence}%"

    return result

# ================================
# ENDPOINTS
# ================================

@app.get("/")
def root():
    return {"message": "Indian Email Verifier API is running"}

@app.get("/verify")
def verify(request: Request, email: str = None, phone: str = None):
    rate_limiter(request)
    return JSONResponse(content=process_verification(email, phone))

@app.post("/verify/bulk")
def verify_bulk(request: Request, data: List[VerifyRequest]):
    rate_limiter(request)

    results = []
    low_risk = 0
    high_risk = 0

    for item in data:
        res = process_verification(item.email, item.phone)
        results.append(res)

        if res["risk_level"] == "low":
            low_risk += 1
        if res["risk_level"] == "high":
            high_risk += 1

    return JSONResponse(content={
        "total": len(results),
        "low_risk": low_risk,
        "high_risk": high_risk,
        "results": results
    })

@app.get("/health")
def health():
    return {"status": "ok"}
