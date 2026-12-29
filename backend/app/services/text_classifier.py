import json
import logging
import math
import os
import re
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("scam_detection.text_classifier")

TOKEN_PATTERN = re.compile(r"(?u)\b\w\w+\b")

try:
    from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS
    STOP_WORDS = set(ENGLISH_STOP_WORDS)
except Exception:
    STOP_WORDS = set()


class JsonLogisticTextClassifier:
    """
    Inference for the trained SMS logistic regression exported to sms_model.json.
    Matches sklearn TfidfVectorizer (ngram 1-2, english stop words, L2, IDF).
    Class 1 = spam / scam.
    """

    def __init__(self):
        self.ready = False
        self.vocabulary: Dict[str, int] = {}
        self.idf: List[float] = []
        self.coefficients: List[float] = []
        self.intercept = 0.0
        self.ngram_min = 1
        self.ngram_max = 2
        self.use_stop_words = True
        self.analyzer = "word"

    def load(self, path: str) -> bool:
        if not path or not os.path.exists(path):
            logger.warning("JSON text model not found at %s", path)
            return False
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.vocabulary = {str(k): int(v) for k, v in data.get("vocabulary", {}).items()}
            self.idf = [float(v) for v in data.get("idf", [])]
            self.coefficients = [float(v) for v in data.get("coefficients", [])]
            self.intercept = float(data.get("intercept", 0.0))
            self.ngram_min = int(data.get("ngram_min", 1))
            self.ngram_max = int(data.get("ngram_max", 2))
            self.analyzer = str(data.get("analyzer", "word")).lower()
            stop = data.get("stop_words", "english")
            self.use_stop_words = bool(stop) and self.analyzer == "word"
            n_feat = len(self.coefficients)
            if n_feat == 0 or len(self.idf) != n_feat:
                logger.error("JSON text model feature size mismatch")
                return False
            self.ready = True
            logger.info("JSON text model loaded (%s features, analyzer=%s).", n_feat, self.analyzer)
            return True
        except Exception as e:
            logger.error("Error loading JSON text model: %s", e)
            return False

    def _tokens(self, text: str) -> List[str]:
        tokens = TOKEN_PATTERN.findall((text or "").lower())
        if self.use_stop_words and STOP_WORDS:
            tokens = [t for t in tokens if t not in STOP_WORDS]
        return tokens

    def _ngrams(self, tokens: List[str]) -> List[str]:
        feats: List[str] = []
        n = len(tokens)
        for size in range(self.ngram_min, self.ngram_max + 1):
            if n < size:
                continue
            for i in range(n - size + 1):
                feats.append(" ".join(tokens[i:i + size]))
        return feats

    def _char_ngrams(self, text: str) -> List[str]:
        raw = (text or "").lower()
        if self.analyzer == "char_wb":
            # sklearn char_wb: n-grams within whitespace-bounded tokens, padded with spaces
            grams: List[str] = []
            for word in re.findall(r"\S+", raw):
                padded = f" {word} "
                for size in range(self.ngram_min, self.ngram_max + 1):
                    if len(padded) < size:
                        continue
                    for i in range(len(padded) - size + 1):
                        grams.append(padded[i:i + size])
            return grams
        grams = []
        for size in range(self.ngram_min, self.ngram_max + 1):
            if len(raw) < size:
                continue
            for i in range(len(raw) - size + 1):
                grams.append(raw[i:i + size])
        return grams

    def _extract_grams(self, text: str) -> List[str]:
        if self.analyzer in ("char", "char_wb"):
            return self._char_ngrams(text)
        return self._ngrams(self._tokens(text))

    def predict_spam_probability(self, text: str) -> Tuple[float, float]:
        """
        Returns (spam_probability 0-1, confidence 0-1).
        """
        if not self.ready:
            return 0.0, 0.5

        counts: Dict[int, float] = {}
        for gram in self._extract_grams(text):
            idx = self.vocabulary.get(gram)
            if idx is None or idx >= len(self.coefficients):
                continue
            counts[idx] = counts.get(idx, 0.0) + 1.0

        if not counts:
            return 0.05, 0.55

        values: Dict[int, float] = {}
        norm_sq = 0.0
        for idx, tf in counts.items():
            val = tf * self.idf[idx]
            values[idx] = val
            norm_sq += val * val

        if norm_sq > 0:
            norm = math.sqrt(norm_sq)
            for idx in values:
                values[idx] /= norm

        logit = self.intercept
        for idx, val in values.items():
            logit += self.coefficients[idx] * val

        # numerically stable sigmoid
        if logit >= 0:
            z = math.exp(-logit)
            prob = 1.0 / (1.0 + z)
        else:
            z = math.exp(logit)
            prob = z / (1.0 + z)

        confidence = max(prob, 1.0 - prob)
        return float(prob), float(confidence)


json_sms_classifier = JsonLogisticTextClassifier()
json_url_classifier = JsonLogisticTextClassifier()

try:
    from app.core.config import settings
    json_sms_classifier.load(settings.SMS_JSON_MODEL_PATH)
    json_url_classifier.load(settings.PHISHING_JSON_MODEL_PATH)
except Exception as e:
    logger.warning("Could not auto-load JSON models: %s", e)


def score_text_with_sms_model(text: str) -> Optional[Tuple[float, float]]:
    if not json_sms_classifier.ready:
        return None
    return json_sms_classifier.predict_spam_probability(text)
