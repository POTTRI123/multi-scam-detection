import re
import logging
from typing import List, Optional
from app.services.risk_engine import RiskEngine
from app.services.text_classifier import json_sms_classifier
from app.schemas.scam_schema import DetectionResponse

logger = logging.getLogger("scam_detection.payment")


class PaymentDetector:
    def __init__(self):
        self.fraud_vpa_keywords = [
            "refund", "support", "helpline", "helpdesk", "customercare", "care",
            "tollfree", "cashback", "reward", "lottery", "gift", "kyc", "verif"
        ]

        self.payment_scam_heuristics = [
            (
                r"upi pin|enter.{0,12}pin.{0,24}(receive|get|claim)|pin.{0,16}(paise|money|cash)",
                "Fraudulent PIN deception: entering UPI PIN always DEBITS money, never receives money",
                95.0,
                "UPI_PIN_REVERSE_SCAM",
            ),
            (
                r"scan.{0,12}qr.{0,24}(receive|get|cashback|refund)",
                "QR deception: scanning QR codes is for SENDING money, not receiving funds",
                90.0,
                "QR_RECEIVE_SCAM",
            ),
            (
                r"collect request|approve.{0,12}request|accept.{0,16}refund",
                "Malicious UPI collect request mimicking a refund",
                80.0,
                "COLLECT_REQUEST_SCAM",
            ),
            (
                r"anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|remote access",
                "Remote desktop app request used for screen takeover / payment fraud",
                95.0,
                "REMOTE_ACCESS_FRAUD",
            ),
            (
                r"advance fee|security deposit|processing fee",
                "Advance-fee fraud requiring payment before claimed funds",
                75.0,
                "ADVANCE_FEE_FRAUD",
            ),
            (
                r"olx|army officer|defense officer|fake buyer",
                "Marketplace / fake buyer payment fraud",
                70.0,
                "MARKETPLACE_BUYER_FRAUD",
            ),
            (
                r"cashback|won.{0,10}(rs|inr)|lucky draw|kyc.{0,12}(pending|block)",
                "Cashback / KYC payment lure",
                40.0,
                "CASHBACK_KYC_LURE",
            ),
            (
                r"pay (immediately|now|within)|penalty|overdue|last warning",
                "Urgent unofficial payment demand",
                35.0,
                "URGENT_PAYMENT_DEMAND",
            ),
        ]

    def extract_upi_id(self, text: str) -> Optional[str]:
        match = re.search(r"[\w.\-]+@[\w\-]+", text or "")
        return match.group(0) if match else None

    def detect(self, payment_text: str, amount: Optional[float] = None, upi_id: Optional[str] = None) -> DetectionResponse:
        clean_text = payment_text.strip() if payment_text else ""
        lower_text = clean_text.lower()
        extracted_vpa = upi_id or self.extract_upi_id(clean_text)

        reasons: List[str] = []
        indicators: List[str] = []
        risk_score = 0.0

        if not clean_text and not extracted_vpa:
            return RiskEngine.assemble_response("payment", 0.0, 1.0, ["No payment details provided"], [])

        for pattern, reason, weight, indicator in self.payment_scam_heuristics:
            if re.search(pattern, lower_text):
                reasons.append(reason)
                indicators.append(indicator)
                risk_score += weight

        if extracted_vpa:
            vpa_lower = extracted_vpa.lower()
            parts = vpa_lower.split("@")
            username = parts[0]
            for kw in self.fraud_vpa_keywords:
                if kw in username:
                    reasons.append(
                        f"UPI ID '{extracted_vpa}' impersonates a '{kw}' entity. Official banks do not accept payments on generic '{kw}' VPAs."
                    )
                    indicators.append("IMPERSONATING_VPA")
                    risk_score += 45.0
                    break

            if re.match(r"^\d{10}$", username) and any(w in lower_text for w in ["urgent", "pay immediately", "penalty", "kyc", "block"]):
                reasons.append(f"Payment targets a personal mobile UPI ({extracted_vpa}) while claiming official urgency")
                indicators.append("PERSONAL_VPA_MISMATCH")
                risk_score += 25.0

        if amount and amount >= 50000.0:
            reasons.append(f"High-value financial transaction (Rs {amount:,.2f}) detected")
            indicators.append("HIGH_VALUE_TRANSACTION")
            risk_score += 10.0

        ml_score = 0.0
        if json_sms_classifier.ready and clean_text:
            spam_prob, _ = json_sms_classifier.predict_spam_probability(clean_text)
            ml_score = spam_prob * 100.0
            if ml_score >= 55.0:
                reasons.append(f"AI/ML model flagged payment message language ({ml_score:.0f}%)")
                indicators.append("ML_CLASSIFIER_FLAG")

        if {"UPI_PIN_REVERSE_SCAM", "QR_RECEIVE_SCAM", "REMOTE_ACCESS_FRAUD"}.intersection(indicators):
            final_score = max(risk_score, 90.0)
        elif risk_score > 0 and ml_score >= 55.0:
            final_score = min(100.0, max(risk_score, ml_score, 0.7 * risk_score + 0.4 * ml_score))
        elif risk_score > 0:
            final_score = min(100.0, risk_score)
        else:
            final_score = ml_score if ml_score >= 55.0 else min(ml_score, 24.0)

        if not reasons:
            reasons.append("Payment details and UPI handle format appear standard. Always confirm receiver identity before entering your UPI PIN.")

        confidence = 0.92 if indicators else 0.75

        return RiskEngine.assemble_response(
            module="payment",
            base_score=final_score,
            confidence=confidence,
            reasons=reasons,
            threat_indicators=indicators
        )


payment_detector = PaymentDetector()
