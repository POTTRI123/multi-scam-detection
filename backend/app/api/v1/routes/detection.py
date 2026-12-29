from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import get_db
from app.models.detection_record import DetectionRecord
from app.schemas.scam_schema import (
    SmsDetectionRequest, WebsiteDetectionRequest, EmailDetectionRequest, PaymentDetectionRequest, DetectionResponse
)
from app.services.sms_detector import sms_detector
from app.services.url_detector import url_detector
from app.services.email_detector import email_detector
from app.services.payment_detector import payment_detector

router = APIRouter(prefix="/api/v1", tags=["Detection"])

def save_record(db: Session, module: str, response: DetectionResponse):
    try:
        record = DetectionRecord(
            module=module,
            input_hash=None,
            input_preview=None,
            classification=response.classification,
            risk_score=response.risk_score,
            risk_level=response.risk_level,
            confidence=response.confidence,
            reasons=None,
            recommended_action=response.recommended_action,
            created_at=response.timestamp
        )
        db.add(record)
        db.commit()
    except Exception as e:
        db.rollback()
        # Non-fatal error; don't disrupt real-time detection response

@router.post("/sms", response_model=DetectionResponse)
def detect_sms_endpoint(req: SmsDetectionRequest, db: Session = Depends(get_db)):
    result = sms_detector.detect(req.message, req.sender)
    save_record(db, "sms", result)
    return result

@router.post("/website", response_model=DetectionResponse)
def detect_website_endpoint(req: WebsiteDetectionRequest, db: Session = Depends(get_db)):
    result = url_detector.detect(req.url)
    save_record(db, "website", result)
    return result

@router.post("/email", response_model=DetectionResponse)
def detect_email_endpoint(req: EmailDetectionRequest, db: Session = Depends(get_db)):
    result = email_detector.detect(req.email_text, req.subject, req.sender)
    save_record(db, "email", result)
    return result

@router.post("/payment", response_model=DetectionResponse)
def detect_payment_endpoint(req: PaymentDetectionRequest, db: Session = Depends(get_db)):
    result = payment_detector.detect(req.payment_text, req.amount, req.upi_id)
    save_record(db, "payment", result)
    return result

@router.get("/history")
def get_history(limit: int = 50, module: str = None, db: Session = Depends(get_db)):
    if settings.production:
        raise HTTPException(404, "History is stored on the device.")
    query = db.query(DetectionRecord)
    if module:
        query = query.filter(DetectionRecord.module == module)
    records = query.order_by(DetectionRecord.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "module": r.module,
            "input_preview": None,
            "classification": r.classification,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "confidence": r.confidence,
            "reasons": [],
            "recommended_action": r.recommended_action,
            "timestamp": r.created_at
        }
        for r in records
    ]
