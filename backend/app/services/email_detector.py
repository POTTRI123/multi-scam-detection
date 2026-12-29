import re
import logging
from typing import List, Optional
from app.services.risk_engine import RiskEngine
from app.services.text_classifier import json_sms_classifier
from app.schemas.scam_schema import DetectionResponse

logger = logging.getLogger("scam_detection.email")


class EmailDetector:
    def __init__(self):
        self.phishing_indicators = [
            (r"urgent|immediate(ly)?|act now|within 24 hours|final notice", "High-pressure urgency intimidation tactic", 30.0, "URGENCY_PRESSURE"),
            (r"verify.{0,20}(identity|account|details)|confirm.{0,20}(password|bank|billing)|update.{0,20}(kyc|billing|account)", "Credential / billing harvesting request", 40.0, "CREDENTIAL_HARVEST"),
            (r"undelivered|shipment|tracking|dhl|fedex|bluedart|india post|parcel", "Courier / shipment tracking scam", 28.0, "COURIER_PHISHING"),
            (r"payroll|direct deposit|wire transfer|hr department|invoice attached", "Business email compromise / invoice lure", 32.0, "BEC_PAYROLL"),
            (r"reset password|security (alert|compromised)|unusual (sign-?in|login)|account suspend", "Fake account security alert", 40.0, "FAKE_SECURITY_ALERT"),
            (r"lottery|you won|prize|gift card|claim reward", "Prize / gift lure", 35.0, "PRIZE_LURE"),
            (r"\botp\b|one[- ]time password|share.{0,10}otp", "OTP theft attempt via email", 45.0, "OTP_THEFT"),
            (r"tax refund|income tax|pan card|aadhaar|kyc pending", "Government / KYC impersonation", 38.0, "GOV_IMPERSONATION"),
        ]

        self.suspicious_extensions = [".exe", ".scr", ".vbs", ".bat", ".iso", ".zip", ".apk", ".hta", ".js"]

        self.brand_names = ("google", "microsoft", "paypal", "amazon", "apple", "netflix", "sbi", "hdfc", "icici")

    def detect(self, email_text: Optional[str] = None, subject: Optional[str] = None, sender: Optional[str] = None) -> DetectionResponse:
        content = (email_text or "").strip()
        subj = (subject or "").strip()
        sndr = (sender or "").strip().lower()
        full_text = f"{subj} {content}".lower()

        reasons: List[str] = []
        indicators: List[str] = []
        score = 0.0

        if not content and not subj:
            return RiskEngine.assemble_response("email", 0.0, 1.0, ["Empty email content"], [])

        if sndr:
            email_match = re.search(r"[\w.\-+]+@([\w.\-]+)", sndr)
            domain = email_match.group(1).lower() if email_match else sndr
            official = {
                "google": ("google.com", "gmail.com"),
                "microsoft": ("microsoft.com", "outlook.com"),
                "paypal": ("paypal.com",),
                "amazon": ("amazon.com", "amazon.in"),
                "apple": ("apple.com",),
                "netflix": ("netflix.com",),
            }
            for brand, hosts in official.items():
                if brand in sndr and not any(domain == h or domain.endswith("." + h) for h in hosts):
                    reasons.append(f"Sender '{sndr}' impersonates {brand} from an unofficial domain")
                    indicators.append("DISPLAY_NAME_SPOOFING")
                    score += 50.0
                    break

        for pattern, reason, weight, indicator in self.phishing_indicators:
            if re.search(pattern, full_text):
                reasons.append(reason)
                indicators.append(indicator)
                score += weight

        for ext in self.suspicious_extensions:
            if ext in full_text:
                reasons.append(f"Mentions high-risk attachment type '{ext}' frequently used in malware delivery")
                indicators.append("DANGEROUS_ATTACHMENT")
                score += 35.0
                break

        urls = re.findall(r"https?://[^\s]+", content + " " + subj)
        if urls:
            reasons.append(f"Contains {len(urls)} embedded link(s) that require domain verification")
            indicators.append("EMBEDDED_LINKS")
            score += 15.0

        ml_score = 0.0
        ml_confidence = 0.7
        if json_sms_classifier.ready:
            spam_prob, ml_confidence = json_sms_classifier.predict_spam_probability(f"{subj} {content}")
            ml_score = spam_prob * 100.0
            if ml_score >= 55.0:
                reasons.append(f"AI/ML text model flagged email language as malicious ({ml_score:.0f}%)")
                indicators.append("ML_CLASSIFIER_FLAG")

        if score > 0 and ml_score > 0:
            final_score = min(100.0, max(score, ml_score, 0.6 * score + 0.5 * ml_score))
        elif score > 0:
            final_score = min(100.0, score)
        else:
            final_score = ml_score

        if not reasons:
            reasons.append("Email text does not contain typical phishing or urgent manipulation triggers.")

        confidence = max(ml_confidence, 0.88 if indicators else 0.70)

        return RiskEngine.assemble_response(
            module="email",
            base_score=final_score,
            confidence=confidence,
            reasons=reasons,
            threat_indicators=indicators
        )


email_detector = EmailDetector()
