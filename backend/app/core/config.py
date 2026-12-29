import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    APP_NAME: str = "Multi Scam Detection API"
    APP_VERSION: str = "2.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = True
    PORT: int = 8000
    HOST: str = "0.0.0.0"

    # SQLite fallback for seamless zero-setup execution, PostgreSQL for production container
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./scam_detection.db")
    POSTGRES_HOST: str = ""
    POSTGRES_DB: str = "scam_detection"
    POSTGRES_USER: str = "scam_app"
    POSTGRES_PASSWORD: str = ""

    # Security
    API_SECRET_KEY: str = os.getenv("API_SECRET_KEY", "multiscam-secure-token-2026")

    # File paths for models
    BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    SPAM_MODEL_PATH: str = os.path.join(BASE_DIR, "spam_model.pkl")
    SPAM_VECTORIZER_PATH: str = os.path.join(BASE_DIR, "spam_vectorizer.pkl")
    PHISHING_MODEL_PATH: str = os.path.join(BASE_DIR, "phishing_model.pkl")
    PHISHING_VECTORIZER_PATH: str = os.path.join(BASE_DIR, "phishing_vectorizer.pkl")
    NEW_WEBSITE_MODEL_PATH: str = os.path.join(BASE_DIR, "new_website_model.pkl")
    SMS_JSON_MODEL_PATH: str = os.path.join(BASE_DIR, "sms_model.json")
    PHISHING_JSON_MODEL_PATH: str = os.path.join(BASE_DIR, "phishing_model.json")
    
    # Gmail credentials
    GMAIL_CREDENTIALS_PATH: str = os.path.join(BASE_DIR, "gmail", "credentials.json")
    GMAIL_TOKEN_PATH: str = os.path.join(BASE_DIR, "gmail", "token.json")
    ANDROID_GMAIL_TOKEN_PATH: str = os.path.join(BASE_DIR, "gmail", "android_gmail_token.json")
    GMAIL_SESSION_ENCRYPTION_KEY: str = ""
    GMAIL_WEB_CLIENT_ID: str = ""
    GMAIL_WEB_CLIENT_SECRET: str = ""
    ENABLE_LOCAL_GMAIL_DEMO: bool = False

    @property
    def production(self) -> bool:
        return self.APP_ENV.strip().casefold() == "production"

    class Config:
        env_file = ".env"
        extra = "allow"

settings = Settings()
