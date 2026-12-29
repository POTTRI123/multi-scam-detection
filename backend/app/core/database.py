import logging
from sqlalchemy import create_engine
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import declarative_base, sessionmaker
from app.core.config import settings

logger = logging.getLogger("scam_detection.database")

if settings.POSTGRES_HOST:
    database_url = URL.create(
        "postgresql", username=settings.POSTGRES_USER, password=settings.POSTGRES_PASSWORD,
        host=settings.POSTGRES_HOST, database=settings.POSTGRES_DB,
    )
else:
    database_url = make_url(settings.DATABASE_URL)

# SQLAlchemy 2.1 defaults bare PostgreSQL URLs to psycopg 3.
# The backend installs psycopg2, so select it explicitly for these URLs.
if database_url.drivername == "postgresql":
    database_url = database_url.set(drivername="postgresql+psycopg2")

if settings.production and (
    database_url.get_backend_name() != "postgresql"
    or database_url.password in (None, "", "postgrespassword")
):
    raise RuntimeError("Production requires PostgreSQL with a configured password.")

connect_args = {"check_same_thread": False} if database_url.get_backend_name() == "sqlite" else {}

try:
    engine = create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True
    )
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
except Exception as e:
    if settings.production:
        raise RuntimeError("Could not initialize the production database engine.") from None
    logger.error("Failed to initialize the database engine (%s)", type(e).__name__)
    # Resilient fallback to local SQLite
    engine = create_engine("sqlite:///./scam_detection.db", connect_args={"check_same_thread": False})
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
