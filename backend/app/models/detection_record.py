import time
from sqlalchemy import Column, Integer, String, Float, Text, BigInteger
from app.core.database import Base

class DetectionRecord(Base):
    __tablename__ = "detection_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    module = Column(String(50), index=True, nullable=False) # sms, website, email, payment
    input_hash = Column(String(64), index=True, nullable=True) # SHA256 of input for deduplication & privacy
    input_preview = Column(String(255), nullable=True) # Redacted preview for review
    classification = Column(String(50), nullable=False) # SAFE, SUSPICIOUS, HIGH_RISK, SCAM
    risk_score = Column(Float, nullable=False) # 0 to 100
    risk_level = Column(String(20), nullable=False) # SAFE, LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(Float, nullable=False) # 0.0 to 1.0
    reasons = Column(Text, nullable=True) # JSON list or newline-separated explanation
    recommended_action = Column(Text, nullable=True)
    created_at = Column(BigInteger, default=lambda: int(time.time() * 1000), index=True)
