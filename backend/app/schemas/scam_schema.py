from typing import List, Optional
from pydantic import BaseModel, Field

class DetectionRequest(BaseModel):
    content: str = Field(..., description="Content to inspect (SMS text, URL, Email text, UPI/Payment text)")
    sender: Optional[str] = Field(None, description="Sender address, phone number or email if available")
    extra_metadata: Optional[dict] = Field(default_factory=dict, description="Additional context")

class SmsDetectionRequest(BaseModel):
    message: str = Field(..., description="Incoming SMS body")
    sender: Optional[str] = Field(None, description="SMS sender identifier or number")

class WebsiteDetectionRequest(BaseModel):
    url: str = Field(..., description="Website or URL to evaluate")

class EmailDetectionRequest(BaseModel):
    email_text: Optional[str] = Field(None, description="Raw email text or snippet")
    subject: Optional[str] = Field(None, description="Email subject")
    sender: Optional[str] = Field(None, description="Email sender address")

class PaymentDetectionRequest(BaseModel):
    payment_text: str = Field(..., description="Payment message, collect request, UPI ID, or QR payload")
    amount: Optional[float] = Field(None, description="Stated transaction amount")
    upi_id: Optional[str] = Field(None, description="Target UPI ID / VPA")

class DetectionResponse(BaseModel):
    module: str # sms, website, email, payment
    classification: str # SAFE, SUSPICIOUS, HIGH_RISK, SCAM
    risk_score: float # 0 to 100
    risk_level: str # SAFE, LOW, MEDIUM, HIGH, CRITICAL
    confidence: float # 0.0 to 1.0
    reasons: List[str] = []
    threat_indicators: List[str] = []
    recommended_action: str
    timestamp: int

class GmailAuthRequest(BaseModel):
    server_auth_code: str = Field(min_length=1, max_length=2048)

class GmailAuthResponse(BaseModel):
    success: bool
    message: str
    session_token: Optional[str] = None

class GmailScanRequest(BaseModel):
    max_results: int = 5
