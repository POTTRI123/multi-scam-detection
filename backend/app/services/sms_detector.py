import os
import re
import joblib
import logging
from typing import List
from app.core.config import settings
from app.services.risk_engine import RiskEngine
from app.services.text_classifier import json_sms_classifier
from app.schemas.scam_schema import DetectionResponse

logger = logging.getLogger("scam_detection.sms")


class SmsDetector:
    def __init__(self):
        self.model = None
        self.vectorizer = None
        self._load_models()

        self.critical_phrases = [
            (r"electricity|power cut|electric bill|eb bill|discom", "Utility / electricity bill threat language", 40.0, "UTILITY_DISCONNECT_SCAM"),
            (r"\bkyc\b|know your customer", "Banking KYC update / block threat", 40.0, "BANKING_KYC_SCAM"),
            (r"pan\s*card|aadhaar|aadhar|uidai", "ID document (PAN/Aadhaar) phishing", 38.0, "ID_UPDATE_SCAM"),
            (r"lottery|jackpot|you (have )?won|won a prize|claim.{0,20}(prize|cash|reward)", "Prize / lottery advance-fee scam", 45.0, "LOTTERY_SCAM"),
            (r"download.{0,20}apk|\.apk\b|install.{0,12}app", "Malicious Android APK delivery", 50.0, "MALICIOUS_APK_DELIVERY"),
            (r"part[- ]time job|work from home|telegram.{0,20}earn|daily income", "Task / job / Telegram fraud", 38.0, "TASK_JOB_SCAM"),
            (r"\botp\b|one[- ]time password|share.{0,12}otp|send.{0,12}otp", "OTP credential theft attempt", 50.0, "OTP_THEFT"),
            (r"instant loan|loan approved|loan credited|payday loan", "Illegal / predatory loan scam", 35.0, "PREDATORY_LOAN_SCAM"),
            (r"customs|parcel|package.{0,20}(pending|held|delivery)|courier|delivery failed", "Courier / delivery fee phishing", 35.0, "DELIVERY_PHISHING"),
            (r"income tax|it refund|tax refund|gst notice", "Income tax / GST refund phishing", 40.0, "INCOME_TAX_SCAM"),
            (r"account.{0,20}(block|suspend|deactivat|restrict)|will be blocked", "Account suspension intimidation", 38.0, "ACCOUNT_THREAT"),
            (r"click (here|now|link)|verify (now|account|immediately)|limited time", "Urgency / click-through lure", 28.0, "URGENCY_LURE"),
            (r"sim (block|blocked)|rbi |npci |upi (block|disable)", "SIM / UPI / RBI impersonation", 40.0, "OFFICIAL_IMPERSONATION"),
            (r"congratulations|selected as winner|lucky winner", "Congratulations / winner lure", 32.0, "WINNER_LURE"),
        ]

        self.shorteners = [
            "bit.ly", "tinyurl.com", "t.co", "is.gd", "shorturl.at", "cutt.ly",
            "rb.gy", "wa.me", "t.me", "ngrok.io", "tiny.cc", "ow.ly"
        ]

    def _load_models(self):
        try:
            if os.path.exists(settings.SPAM_MODEL_PATH) and os.path.exists(settings.SPAM_VECTORIZER_PATH):
                self.model = joblib.load(settings.SPAM_MODEL_PATH)
                self.vectorizer = joblib.load(settings.SPAM_VECTORIZER_PATH)
                logger.info("SMS Scikit-learn pickle models loaded.")
        except Exception as e:
            logger.error("Error loading SMS pickle models: %s", e)

        if json_sms_classifier.load(settings.SMS_JSON_MODEL_PATH):
            logger.info("SMS JSON detection model ready.")
        elif not self.model:
            logger.warning("No SMS ML model available; using heuristics only.")

    def _ml_score(self, clean_text: str):
        ml_score = 0.0
        ml_confidence = 0.5
        used = False

        if json_sms_classifier.ready:
            spam_prob, ml_confidence = json_sms_classifier.predict_spam_probability(clean_text)
            ml_score = spam_prob * 100.0
            used = True
        elif self.model and self.vectorizer:
            try:
                features = self.vectorizer.transform([clean_text])
                if hasattr(self.model, "predict_proba"):
                    proba = self.model.predict_proba(features)[0]
                    spam_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])
                    ml_score = spam_prob * 100.0
                    ml_confidence = max(spam_prob, 1.0 - spam_prob)
                else:
                    pred = self.model.predict(features)[0]
                    ml_score = 80.0 if str(pred).lower() in ("1", "spam", "scam") else 10.0
                    ml_confidence = 0.8
                used = True
            except Exception as e:
                logger.error("Error during SMS pickle inference: %s", e)

        return ml_score, ml_confidence, used

    def detect(self, message: str, sender: str = None) -> DetectionResponse:
        clean_text = message.strip() if message else ""
        lower_text = clean_text.lower()

        reasons: List[str] = []
        indicators: List[str] = []
        rule_score = 0.0

        if not clean_text:
            return RiskEngine.assemble_response("sms", 0.0, 1.0, ["Empty message body"], [])

        for pattern, reason, weight, indicator in self.critical_phrases:
            if re.search(pattern, lower_text):
                reasons.append(reason)
                indicators.append(indicator)
                rule_score += weight

        for shortener in self.shorteners:
            if shortener in lower_text:
                reasons.append(f"Contains suspicious shortened / messaging link ({shortener})")
                indicators.append("SHORTENED_URL")
                rule_score += 25.0
                break

        if re.search(r"https?://|www\.", lower_text):
            if "SHORTENED_URL" not in indicators:
                reasons.append("Contains unverified external link")
                indicators.append("EXTERNAL_URL")
                rule_score += 18.0

        if re.search(r"\+?91[6-9]\d{9}|\b[6-9]\d{9}\b", lower_text) and any(
            kw in lower_text for kw in ["call", "contact", "helpline", "officer", "whatsapp"]
        ):
            reasons.append("Directs victim to call unofficial mobile number pretending to be official support")
            indicators.append("UNOFFICIAL_HELPLINE")
            rule_score += 22.0

        ml_score, ml_confidence, ml_used = self._ml_score(clean_text)
        if ml_used and ml_score >= 55.0:
            reasons.append(f"AI/ML spam model flagged message as malicious ({ml_score:.0f}% spam probability)")
            indicators.append("ML_CLASSIFIER_FLAG")

        critical = {"OTP_THEFT", "MALICIOUS_APK_DELIVERY"}
        if critical.intersection(indicators):
            final_score = max(rule_score, ml_score, 80.0)
            final_confidence = max(ml_confidence, 0.9)
        elif rule_score > 0 and ml_used:
            final_score = min(100.0, max(rule_score, ml_score, 0.6 * rule_score + 0.5 * ml_score))
            final_confidence = max(ml_confidence, 0.85)
        elif rule_score > 0:
            final_score = min(100.0, rule_score)
            final_confidence = 0.86
        else:
            final_score = ml_score
            final_confidence = ml_confidence

        if not reasons:
            reasons.append("No recognized phishing or scam patterns detected.")

        return RiskEngine.assemble_response(
            module="sms",
            base_score=final_score,
            confidence=final_confidence,
            reasons=reasons,
            threat_indicators=indicators
        )


sms_detector = SmsDetector()
