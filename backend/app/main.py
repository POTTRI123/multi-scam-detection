import logging
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from app.core.config import settings
from app.core.database import Base, engine
from app.api.v1.routes.detection import router as detection_router
from app.api.v1.routes.gmail import router as gmail_router
from app.services.sms_detector import sms_detector
from app.services.url_detector import url_detector
from app.services.email_detector import email_detector
from app.services.payment_detector import payment_detector
from app.services.text_classifier import json_sms_classifier, json_url_classifier

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("scam_detection.main")

# Auto-migrate database tables
try:
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables initialized successfully.")
except Exception as e:
    if settings.production:
        raise RuntimeError("Could not initialize production database tables.") from None
    logger.error("Error initializing database tables (%s)", type(e).__name__)

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Production Multi Scam Detection API with unified risk scoring for SMS, Website, Email, and Financial threats."
)

# Enable CORS for cross-origin mobile clients and local dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=[] if settings.production else ["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include v1 modular routers
app.include_router(detection_router)
app.include_router(gmail_router)

# Health check
@app.get("/health", tags=["Health"])
def health_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse(status_code=503, content={"success": False, "status": "database unavailable"})
    sms_ready = json_sms_classifier.ready or sms_detector.model is not None
    url_ready = json_url_classifier.ready or url_detector.phishing_model is not None
    return {
        "success": True,
        "status": "healthy",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "sms_model": sms_ready,
        "sms_vectorizer": sms_detector.vectorizer is not None or json_sms_classifier.ready,
        "phishing_model": url_ready,
        "phishing_vectorizer": url_detector.phishing_vectorizer is not None or json_url_classifier.ready,
        "new_website_model": url_ready,
        "gmail_detector": True,
        "android_gmail": bool(settings.GMAIL_SESSION_ENCRYPTION_KEY) and (
            not settings.production or bool(settings.GMAIL_WEB_CLIENT_ID and settings.GMAIL_WEB_CLIENT_SECRET)
        ),
        "models": {
            "sms_json": json_sms_classifier.ready,
            "sms_pickle": sms_detector.model is not None,
            "url_json": json_url_classifier.ready,
            "url_pickle": url_detector.phishing_model is not None,
        },
    }

# =========================================================================
# BACKWARDS COMPATIBILITY ROUTES FOR LEGACY CLIENT CALLS
# =========================================================================

def _legacy_sms_label(result):
    if result.classification in ("SCAM", "HIGH_RISK") or result.risk_score >= 50:
        return "SCAM"
    if result.classification == "SUSPICIOUS":
        return "SUSPICIOUS"
    return "NOT SCAM"


def _legacy_url_label(result):
    if result.classification in ("SCAM", "HIGH_RISK") or result.risk_score >= 50:
        return "PHISHING"
    if result.classification == "SUSPICIOUS":
        return "SUSPICIOUS"
    return "LEGITIMATE"


@app.post("/predict/sms", tags=["Legacy Compatibility"])
async def legacy_predict_sms(request: Request):
    data = await request.json()
    message = data.get("message", "")
    sender = data.get("sender")
    result = sms_detector.detect(message, sender)
    label = _legacy_sms_label(result)
    return {
        "success": True,
        "prediction": label,
        "label": label,
        "classification": result.classification,
        "confidence": round(result.confidence * 100, 1),
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
        "reasons": result.reasons,
        "threat_indicators": result.threat_indicators,
        "message": "; ".join(result.reasons)
    }


@app.post("/predict/phishing", tags=["Legacy Compatibility"])
async def legacy_predict_phishing(request: Request):
    data = await request.json()
    url = data.get("url", "")
    result = url_detector.detect(url)
    label = _legacy_url_label(result)
    domain = url_detector.extract_domain(url)
    is_phish = label == "PHISHING"
    return {
        "success": True,
        "prediction": label,
        "label": label,
        "classification": result.classification,
        "confidence": round(result.confidence * 100, 1),
        "phishing_probability": result.risk_score if is_phish else max(result.risk_score, 1.0),
        "legitimate_probability": max(0.0, 100.0 - result.risk_score),
        "risk_score": result.risk_score,
        "risk_level": "HIGH" if is_phish else result.risk_level,
        "url": url,
        "domain": domain,
        "reasons": result.reasons,
        "threat_indicators": result.threat_indicators,
        "message": "; ".join(result.reasons)
    }


@app.post("/predict/email", tags=["Legacy Compatibility"])
async def legacy_predict_email(request: Request):
    data = await request.json()
    result = email_detector.detect(
        data.get("email_text") or data.get("message") or data.get("body") or "",
        data.get("subject"),
        data.get("sender") or data.get("from")
    )
    label = "SCAM" if result.classification in ("SCAM", "HIGH_RISK") or result.risk_score >= 50 else (
        "SUSPICIOUS" if result.classification == "SUSPICIOUS" else "NOT SCAM"
    )
    return {
        "success": True,
        "prediction": label,
        "label": label,
        "classification": result.classification,
        "confidence": round(result.confidence * 100, 1),
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
        "reasons": result.reasons,
        "threat_indicators": result.threat_indicators,
        "message": "; ".join(result.reasons)
    }


@app.post("/predict/new-website", tags=["Legacy Compatibility"])
async def legacy_predict_new_website(request: Request):
    data = await request.json()
    url = data.get("url", "")
    result = url_detector.detect(url)
    label = _legacy_url_label(result)
    domain = url_detector.extract_domain(url)
    is_phish = label == "PHISHING"
    if result.risk_score >= 70:
        prediction = "HIGH PHISHING"
        risk = "HIGH"
    elif result.risk_score >= 40:
        prediction = "MEDIUM SUSPICIOUS"
        risk = "MEDIUM"
    else:
        prediction = "LIKELY LEGITIMATE"
        risk = "LOW"
    return {
        "success": True,
        "prediction": prediction,
        "label": risk,
        "risk": risk,
        "score": result.risk_score,
        "confidence": round(result.confidence * 100, 1),
        "classification": result.classification,
        "phishing_probability": result.risk_score if is_phish else max(result.risk_score, 1.0),
        "legitimate_probability": max(0.0, 100.0 - result.risk_score),
        "risk_score": result.risk_score,
        "risk_level": "HIGH" if is_phish else result.risk_level,
        "url": url,
        "domain": domain,
        "reasons": result.reasons,
        "threat_indicators": result.threat_indicators,
        "message": "; ".join(result.reasons),
    }


@app.post("/predict/payment", tags=["Legacy Compatibility"])
async def legacy_predict_payment(request: Request):
    data = await request.json()
    result = payment_detector.detect(
        data.get("payment_text") or data.get("message") or data.get("text") or "",
        data.get("amount"),
        data.get("upi_id") or data.get("upi")
    )
    label = "SCAM" if result.classification in ("SCAM", "HIGH_RISK") or result.risk_score >= 50 else (
        "SUSPICIOUS" if result.classification == "SUSPICIOUS" else "NOT SCAM"
    )
    return {
        "success": True,
        "prediction": label,
        "label": label,
        "classification": result.classification,
        "confidence": round(result.confidence * 100, 1),
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
        "reasons": result.reasons,
        "threat_indicators": result.threat_indicators,
        "message": "; ".join(result.reasons)
    }

@app.get("/", tags=["Root"])
def root():
    return {
        "success": True,
        "message": "Multi Scam Detection API is running. Access interactive docs at /docs",
        "modules": {
            "sms": json_sms_classifier.ready or sms_detector.model is not None,
            "phishing": json_url_classifier.ready or url_detector.phishing_model is not None,
            "new_website": json_url_classifier.ready or url_detector.phishing_model is not None,
            "gmail": True,
            "android_gmail": bool(settings.GMAIL_SESSION_ENCRYPTION_KEY),
        },
        "endpoints": {
            "sms": "/api/v1/sms",
            "website": "/api/v1/website",
            "email": "/api/v1/email",
            "payment": "/api/v1/payment",
            "history": "/api/v1/history",
            "legacy_sms": "/predict/sms",
            "legacy_phishing": "/predict/phishing",
            "legacy_new_website": "/predict/new-website",
            "legacy_email": "/predict/email",
            "legacy_payment": "/predict/payment",
            "gmail_scan": "/gmail/scan",
            "gmail_android_scan": "/gmail/android-scan",
            "gmail_android_auth": "/gmail/android-auth",
            "gmail_automatic_results": "/gmail/automatic-results",
            "legacy_gmail": "/predict/gmail",
            "docs": "/docs"
        }
    }
