import os
import re
import joblib
import logging
import numpy as np
from urllib.parse import urlparse
from scipy.sparse import hstack, csr_matrix
from typing import List
from app.core.config import settings
from app.services.risk_engine import RiskEngine
from app.services.text_classifier import json_url_classifier
from app.schemas.scam_schema import DetectionResponse

logger = logging.getLogger("scam_detection.url")

class UrlDetector:
    def __init__(self):
        self.phishing_model = None
        self.phishing_vectorizer = None
        self.new_website_model = None
        self._load_models()

        self.trusted_domains = {
            "google.com", "google.co.in", "gmail.com", "youtube.com", "chatgpt.com", "openai.com",
            "microsoft.com", "apple.com", "amazon.com", "amazon.in", "flipkart.com", "github.com",
            "linkedin.com", "x.com", "twitter.com", "reddit.com", "paypal.com", "sbi.co.in",
            "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com", "phonepe.com", "wikipedia.org"
        }

        self.brand_spoof_map = {
            "paypal": "paypal.com",
            "google": "google.com",
            "apple": "apple.com",
            "amazon": "amazon.com",
            "netflix": "netflix.com",
            "microsoft": "microsoft.com",
            "sbi": "sbi.co.in",
            "hdfc": "hdfcbank.com",
            "icici": "icicibank.com",
            "axis": "axisbank.com",
            "paytm": "paytm.com",
            "phonepe": "phonepe.com"
        }

        self.suspicious_words = [
            "login", "signin", "sign-in", "verify", "verification", "secure", "account",
            "update", "confirm", "password", "payment", "invoice", "bank", "wallet",
            "crypto", "bonus", "prize", "free", "urgent", "alert", "suspended",
            "unlock", "recover", "credential", "authenticate", "paypal", "amazon", "microsoft"
        ]

        self.suspicious_tlds = {
            ".xyz", ".top", ".club", ".work", ".click", ".buzz", ".cam", ".cfd", ".monster", ".gq", ".cf", ".tk", ".ml"
        }

        self.shorteners = [
            "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"
        ]

    def _load_models(self):
        try:
            if os.path.exists(settings.PHISHING_MODEL_PATH) and os.path.exists(settings.PHISHING_VECTORIZER_PATH):
                self.phishing_model = joblib.load(settings.PHISHING_MODEL_PATH)
                self.phishing_vectorizer = joblib.load(settings.PHISHING_VECTORIZER_PATH)
                logger.info("Phishing TF-IDF models loaded.")
            if os.path.exists(settings.NEW_WEBSITE_MODEL_PATH):
                self.new_website_model = joblib.load(settings.NEW_WEBSITE_MODEL_PATH)
                logger.info("New website RandomForest model loaded.")
        except Exception as e:
            logger.error(f"Error loading URL pickle models: {e}")

        if json_url_classifier.ready:
            logger.info("URL JSON phishing model ready.")
        elif not self.phishing_model:
            logger.warning("No URL ML model available; using heuristics only.")

    def extract_domain(self, url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if "@" in domain:
                domain = domain.split("@")[-1]
            if ":" in domain:
                domain = domain.split(":")[0]
            if domain.startswith("www."):
                domain = domain[4:]
            return domain
        except Exception:
            return ""

    def _extract_25_security_features(self, url: str) -> np.ndarray:
        clean_url = url.lower().strip()
        domain = self.extract_domain(clean_url)
        features = []

        features.append(len(clean_url)) # 1: URL length
        features.append(len(domain)) # 2: Domain length
        features.append(clean_url.count(".")) # 3: Dots
        features.append(clean_url.count("-")) # 4: Hyphens
        features.append(clean_url.count("_")) # 5: Underscores
        features.append(clean_url.count("/")) # 6: Slashes
        features.append(clean_url.count("?")) # 7: Question marks
        features.append(clean_url.count("=")) # 8: Equals
        features.append(clean_url.count("&")) # 9: Ampersands
        features.append(clean_url.count("%")) # 10: Percent
        features.append(clean_url.count("@")) # 11: @
        features.append(clean_url.count(":")) # 12: :
        features.append(clean_url.count("#")) # 13: #
        features.append(sum(c.isdigit() for c in clean_url)) # 14: Digits
        features.append(sum(c.isalpha() for c in clean_url)) # 15: Letters
        features.append(sum(not c.isalnum() for c in clean_url)) # 16: Special characters
        features.append(1 if clean_url.startswith("https://") else 0) # 17: HTTPS
        features.append(1 if clean_url.startswith("http://") else 0) # 18: HTTP
        
        # 19: IP host pattern
        features.append(1 if re.search(r"https?://(?:\d{1,3}\.){3}\d{1,3}", clean_url) else 0)
        
        # 20: Suspicious words count
        features.append(sum(1 for w in self.suspicious_words if w in clean_url))
        
        # 21: URL shorteners count
        features.append(sum(1 for s in self.shorteners if s in clean_url))
        
        # 22: Subdomains count
        features.append(max(0, domain.count(".") - 1))
        
        # 23: Double slash inside path
        clean_path = clean_url.replace("https://", "").replace("http://", "")
        features.append(1 if "//" in clean_path else 0)
        
        # 24: Contains www
        features.append(1 if "www." in clean_url else 0)
        
        # 25: Trusted domain flag
        features.append(1 if domain in self.trusted_domains else 0)

        return np.array(features, dtype=float).reshape(1, -1)

    def detect(self, raw_url: str) -> DetectionResponse:
        url = raw_url.strip() if raw_url else ""
        if not url:
            return RiskEngine.assemble_response("website", 0.0, 1.0, ["Empty URL provided"], [])

        domain = self.extract_domain(url)
        reasons: List[str] = []
        indicators: List[str] = []
        heuristic_score = 0.0

        # 1. Trusted domain bypass
        if domain in self.trusted_domains or any(domain.endswith("." + td) for td in self.trusted_domains):
            return RiskEngine.assemble_response(
                module="website",
                base_score=0.0,
                confidence=0.99,
                reasons=[f"Domain '{domain}' is a verified legitimate service."],
                threat_indicators=["VERIFIED_LEGITIMATE_DOMAIN"]
            )

        # 2. IP Address as host
        if re.search(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain):
            reasons.append(f"Host uses a direct IP address ({domain}) instead of a verified domain name")
            indicators.append("IP_HOST_ADDRESS")
            heuristic_score += 45.0

        # 3. Brand Impersonation / Typosquatting
        for brand, legitimate_host in self.brand_spoof_map.items():
            if brand in domain and domain != legitimate_host and not domain.endswith("." + legitimate_host):
                reasons.append(f"Suspicious brand impersonation: Contains '{brand}' but is NOT hosted on official '{legitimate_host}'")
                indicators.append("BRAND_IMPERSONATION")
                heuristic_score += 55.0
                break

        # 4. Suspicious TLD check
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                reasons.append(f"Uses a high-risk / low-reputation top level domain ({tld}) commonly associated with phishing campaigns")
                indicators.append("SUSPICIOUS_TLD")
                heuristic_score += 30.0
                break

        # 5. URL Shortener check
        if domain in set(self.shorteners):
            reasons.append(f"Masked redirect shortener detected ({domain}) hiding the final destination")
            indicators.append("URL_SHORTENER")
            heuristic_score += 25.0

        # 6. Sensitive keywords in path/subdomain
        lower_url = url.lower()
        phishing_kw = ["login", "verify", "secure", "banking", "wallet", "kyc", "signin", "password", "credential", "account", "update"]
        found_kw = [kw for kw in phishing_kw if kw in lower_url]
        if found_kw:
            reasons.append(f"URL requests sensitive authentication/banking actions: {', '.join(found_kw[:4])}")
            indicators.append("CREDENTIAL_HARVESTING_PATH")
            heuristic_score += 28.0

        if domain.count("-") >= 2 or domain.count(".") >= 3:
            reasons.append("Domain uses unusual hyphenation or nested subdomains typical of phishing hosts")
            indicators.append("SUSPICIOUS_DOMAIN_STRUCTURE")
            heuristic_score += 20.0

        if "@" in url.replace("://", ""):
            reasons.append("URL contains '@' which can hide the real destination host")
            indicators.append("AT_SIGN_OBFUSCATION")
            heuristic_score += 40.0

        # 7. Machine Learning Phishing Evaluation
        # Prefer JSON export (Python 3.14 / pickle-free). Fall back to sklearn pickles.
        ml_score = 0.0
        ml_confidence = 0.5
        ml_used = False
        if json_url_classifier.ready:
            spam_prob, ml_confidence = json_url_classifier.predict_spam_probability(url)
            ml_score = spam_prob * 100.0
            ml_used = True
        elif self.phishing_model and self.phishing_vectorizer:
            try:
                tfidf_features = self.phishing_vectorizer.transform([url])
                sec_features = csr_matrix(self._extract_25_security_features(url))
                combined = hstack([tfidf_features, sec_features], format="csr")

                if hasattr(self.phishing_model, "predict_proba"):
                    proba = self.phishing_model.predict_proba(combined)[0]
                    prob_phish = float(proba[1]) if len(proba) > 1 else float(proba[0])
                    ml_score = prob_phish * 100.0
                    ml_confidence = max(prob_phish, 1.0 - prob_phish)
                else:
                    pred = self.phishing_model.predict(combined)[0]
                    ml_score = 85.0 if pred in [1, "phishing", "bad"] else 15.0
                    ml_confidence = 0.8
                ml_used = True
            except Exception as e:
                logger.error(f"Error during URL pickle inference: {e}")

        if ml_used and ml_score >= 60.0:
            reasons.append(f"AI Phishing classifier identified malicious URL structure ({ml_score:.0f}% probability)")
            indicators.append("ML_PHISHING_FLAG")

        # 8. Ensemble scoring
        if heuristic_score > 0:
            final_score = max(heuristic_score, ml_score)
            final_confidence = max(ml_confidence, 0.88)
        else:
            # A weak model signal on its own should not trigger a warning.
            final_score = ml_score if ml_score >= 60.0 else min(ml_score, 24.0)
            final_confidence = ml_confidence

        if not reasons:
            reasons.append("No common URL phishing patterns identified.")

        return RiskEngine.assemble_response(
            module="website",
            base_score=final_score,
            confidence=final_confidence,
            reasons=reasons,
            threat_indicators=indicators
        )

url_detector = UrlDetector()
