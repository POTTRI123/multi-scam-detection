import time
from typing import List, Tuple
from app.schemas.scam_schema import DetectionResponse


class RiskEngine:
    """
    Central Risk Engine standardizing scores, classifications,
    confidence levels, and explainable guidance across all detection channels.
    """

    @staticmethod
    def calculate_risk_level(score: float) -> Tuple[str, str]:
        score = max(0.0, min(100.0, score))
        if score >= 70.0:
            return "SCAM", "CRITICAL"
        elif score >= 50.0:
            return "HIGH_RISK", "HIGH"
        elif score >= 25.0:
            return "SUSPICIOUS", "MEDIUM"
        elif score >= 12.0:
            return "SAFE", "LOW"
        else:
            return "SAFE", "SAFE"

    @staticmethod
    def build_recommendation(classification: str, module: str) -> str:
        if classification == "SCAM":
            if module == "payment":
                return "DO NOT PAY or accept request. Legitimate entities will never ask for PIN or advance fees. Report fraud to cybercrime.gov.in."
            elif module == "website":
                return "DANGEROUS SITE. Do not enter credentials, credit cards, or personal info. Close this tab immediately."
            elif module == "sms":
                return "CRITICAL SCAM DETECTED. Do not call numbers or tap links. Block sender and report as spam."
            elif module == "email":
                return "DANGEROUS PHISHING EMAIL. Do not click links or download attachments. Mark as Phishing."
            return "CRITICAL THREAT. Cease interaction immediately."

        elif classification == "HIGH_RISK":
            return "High probability of threat. Exercise extreme caution, verify directly through official channels."

        elif classification == "SUSPICIOUS":
            return "Suspicious indicators found. Verify sender authenticity before clicking or responding."

        else:
            return "No obvious threat indicators detected. Stay vigilant."

    @classmethod
    def assemble_response(
        cls,
        module: str,
        base_score: float,
        confidence: float,
        reasons: List[str],
        threat_indicators: List[str]
    ) -> DetectionResponse:
        base_score = max(0.0, min(100.0, base_score))
        classification, risk_level = cls.calculate_risk_level(base_score)
        recommendation = cls.build_recommendation(classification, module)

        return DetectionResponse(
            module=module,
            classification=classification,
            risk_score=round(base_score, 1),
            risk_level=risk_level,
            confidence=round(min(max(confidence, 0.0), 1.0), 2),
            reasons=reasons,
            threat_indicators=threat_indicators,
            recommended_action=recommendation,
            timestamp=int(time.time() * 1000)
        )
