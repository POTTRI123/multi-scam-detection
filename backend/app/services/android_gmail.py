"""Isolated Gmail authorization and scan state for Android installations."""

import hashlib
import json
import logging
import secrets
import time

import requests
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google.auth.exceptions import RefreshError, TransportError
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from sqlalchemy import BigInteger, Column, ForeignKey, Integer, String, Text, delete, select, update

from app.core.config import settings
from app.core.database import Base, get_db

logger = logging.getLogger(__name__)
bearer = HTTPBearer(auto_error=False)
READ_ONLY = "https://www.googleapis.com/auth/gmail.readonly"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SESSION_SECONDS = 60 * 60 * 24 * 90
SCAN_LEASE_SECONDS = 120


class AndroidMailbox(Base):
    __tablename__ = "android_mailboxes"

    id = Column(String(64), primary_key=True)
    authorization = Column(Text, nullable=False)
    expires_at = Column(BigInteger, nullable=False)
    scan_lease = Column(String(64), nullable=True)
    lease_expires_at = Column(BigInteger, nullable=False, default=0)
    last_scan_at = Column(BigInteger, nullable=True)


class AndroidMailboxResult(Base):
    __tablename__ = "android_mailbox_results"

    mailbox_id = Column(String(64), ForeignKey("android_mailboxes.id", ondelete="CASCADE"), primary_key=True)
    message_id = Column(String(160), primary_key=True)
    scanned_at = Column(BigInteger, nullable=False)
    risk_score = Column(Integer, nullable=False)
    result_json = Column(Text, nullable=False)


def _cipher():
    if not settings.GMAIL_SESSION_ENCRYPTION_KEY:
        raise HTTPException(503, "Android Gmail is not configured on this server.")
    try:
        # Render generates standard Base64. Fernet expects the URL-safe alphabet.
        key = settings.GMAIL_SESSION_ENCRYPTION_KEY.translate(str.maketrans("+/", "-_"))
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeError):
        raise HTTPException(503, "Android Gmail encryption is not configured correctly.") from None


def _digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def get_mailbox(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db=Depends(get_db),
):
    if credentials is None or not credentials.credentials.isascii() or len(credentials.credentials) != 43:
        raise HTTPException(401, "Connect Gmail to continue.")
    mailbox = db.get(AndroidMailbox, _digest(credentials.credentials))
    if mailbox is None or not mailbox.authorization or mailbox.expires_at <= int(time.time()):
        raise HTTPException(401, "Reconnect Gmail to continue.")
    return mailbox


def _exchange(code):
    if settings.GMAIL_WEB_CLIENT_ID and settings.GMAIL_WEB_CLIENT_SECRET:
        config = {
            "client_id": settings.GMAIL_WEB_CLIENT_ID,
            "client_secret": settings.GMAIL_WEB_CLIENT_SECRET,
        }
    elif settings.production:
        raise HTTPException(503, "Production Gmail OAuth credentials are not configured.")
    else:
        from gmail.gmail_auth import get_server_client_config

        config = get_server_client_config()
    try:
        response = requests.post(
            TOKEN_URL,
            data={
                "code": code,
                "client_id": config["client_id"],
                "client_secret": config["client_secret"],
                "grant_type": "authorization_code",
                "redirect_uri": "",
            },
            timeout=15,
        )
    except requests.RequestException:
        raise HTTPException(503, "Google authorization is temporarily unavailable.") from None
    if response.status_code >= 500 or response.status_code == 429:
        raise HTTPException(503, "Google authorization is temporarily unavailable.")
    if not response.ok:
        try:
            google_error = response.json().get("error")
        except (ValueError, AttributeError):
            google_error = None
        if google_error in ("invalid_client", "unauthorized_client"):
            logger.warning("Google rejected the backend OAuth client (%s)", google_error)
            raise HTTPException(503, "Google rejected the backend OAuth client configuration.")
        logger.info("Google rejected the Gmail authorization code (HTTP %s)", response.status_code)
        raise HTTPException(400, "Google declined this authorization. Connect Gmail again.")
    data = response.json()
    has_scope = READ_ONLY in data.get("scope", "").split()
    has_refresh_token = bool(data.get("refresh_token"))
    has_access_token = bool(data.get("access_token"))
    if not (has_scope and has_refresh_token and has_access_token):
        logger.warning("Incomplete Gmail grant (readonly=%s, refresh=%s, access=%s)",
                       has_scope, has_refresh_token, has_access_token)
        raise HTTPException(400, "Grant Gmail read-only access and allow offline access.")
    return Credentials(
        token=data["access_token"],
        refresh_token=data["refresh_token"],
        token_uri=TOKEN_URL,
        client_id=config["client_id"],
        client_secret=config["client_secret"],
        scopes=[READ_ONLY],
    )


def authorize_android(db, code):
    cipher = _cipher()
    try:
        credentials = _exchange(code)
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        logger.warning("Google OAuth configuration or response error (%s)", type(error).__name__)
        raise HTTPException(503, "Android Gmail authorization is unavailable.") from None
    token = secrets.token_urlsafe(32)
    db.add(AndroidMailbox(
        id=_digest(token),
        authorization=cipher.encrypt(credentials.to_json().encode()).decode("ascii"),
        expires_at=int(time.time()) + SESSION_SECONDS,
    ))
    db.commit()
    return token


def _read_result(analysis, message_id):
    verdict = analysis.get("result", "UNKNOWN")
    return {
        "message_id": message_id,
        "result": verdict,
        "risk_level": {"SCAM": "HIGH", "SUSPICIOUS": "MEDIUM", "NOT_SCAM": "LOW"}.get(verdict, "UNKNOWN"),
        "risk_score": analysis.get("risk_score", 0),
        "confidence": analysis.get("confidence", 0),
    }


def scan_android(db, mailbox, max_results):
    from gmail.gmail_detector import analyze_gmail_message

    cipher = _cipher()
    mailbox_id = mailbox.id
    lease = secrets.token_hex(16)
    now = int(time.time())
    acquired = db.execute(update(AndroidMailbox).where(
        AndroidMailbox.id == mailbox_id,
        AndroidMailbox.lease_expires_at <= now,
    ).values(scan_lease=lease, lease_expires_at=now + SCAN_LEASE_SECONDS)).rowcount
    db.commit()
    if acquired != 1:
        raise HTTPException(409, "A Gmail scan is already running.")
    try:
        credentials = Credentials.from_authorized_user_info(
            json.loads(cipher.decrypt(mailbox.authorization.encode())), scopes=[READ_ONLY]
        )
        # The server only keeps the bounded set of new scans returned from this rolling inbox window.
        credentials.refresh(GoogleRequest())
        gmail = build("gmail", "v1", credentials=credentials, cache_discovery=False)
        messages = gmail.users().messages()
        results = []
        page = None
        # Look past already-processed entries, with an upper bound per scan.
        for _ in range(3):
            response = messages.list(userId="me", labelIds=["INBOX"], maxResults=50, pageToken=page).execute()
            ids = list(dict.fromkeys(entry["id"] for entry in response.get("messages", [])))
            processed = set(db.scalars(select(AndroidMailboxResult.message_id).where(
                AndroidMailboxResult.mailbox_id == mailbox_id,
                AndroidMailboxResult.message_id.in_(ids),
            )))
            for message_id in ids:
                if message_id in processed:
                    continue
                message = messages.get(userId="me", id=message_id, format="full").execute()
                analysis = analyze_gmail_message(message)
                if analysis.get("success") is False:
                    raise HTTPException(502, "Failed to analyze a Gmail message.")
                result = _read_result(analysis, message_id)
                db.add(AndroidMailboxResult(
                    mailbox_id=mailbox_id, message_id=message_id, scanned_at=now,
                    risk_score=round(float(result["risk_score"])), result_json=json.dumps(result),
                ))
                results.append({
                    **result,
                    "sender": analysis.get("sender", ""),
                    "subject": analysis.get("subject", ""),
                    "suspicious_words": analysis.get("suspicious_words", []),
                })
                if len(results) >= max_results:
                    break
            page = response.get("nextPageToken")
            if not page or len(results) >= max_results:
                break
        released = db.execute(update(AndroidMailbox).where(
            AndroidMailbox.id == mailbox_id, AndroidMailbox.scan_lease == lease,
        ).values(
            authorization=cipher.encrypt(credentials.to_json().encode()).decode("ascii"),
            last_scan_at=now, scan_lease=None, lease_expires_at=0,
        )).rowcount
        if released != 1:
            raise HTTPException(409, "Gmail scan expired. Retry the scan.")
        db.commit()
        return results
    except RefreshError as error:
        if error.retryable:
            raise HTTPException(503, "Google authorization is temporarily unavailable.") from None
        db.rollback()
        db.execute(update(AndroidMailbox).where(
            AndroidMailbox.id == mailbox_id, AndroidMailbox.scan_lease == lease,
        ).values(authorization=""))
        db.commit()
        raise HTTPException(401, "Gmail authorization expired or was revoked.") from None
    except HttpError as error:
        if error.resp.status == 401:
            raise HTTPException(401, "Reconnect Gmail to continue.") from None
        raise HTTPException(503, "Gmail is temporarily unavailable.") from None
    except TransportError:
        raise HTTPException(503, "Gmail is temporarily unavailable.") from None
    except InvalidToken:
        raise HTTPException(503, "Stored Gmail authorization could not be decrypted.") from None
    finally:
        db.rollback()
        db.execute(update(AndroidMailbox).where(
            AndroidMailbox.id == mailbox_id, AndroidMailbox.scan_lease == lease,
        ).values(scan_lease=None, lease_expires_at=0))
        db.commit()


def saved_results(db, mailbox):
    rows = db.scalars(select(AndroidMailboxResult).where(
        AndroidMailboxResult.mailbox_id == mailbox.id,
    ).order_by(AndroidMailboxResult.scanned_at.desc(), AndroidMailboxResult.message_id).limit(100))
    return [json.loads(row.result_json) for row in rows]


def disconnect_android(db, mailbox):
    cipher = _cipher()
    mailbox_id = mailbox.id
    lease = secrets.token_hex(16)
    now = int(time.time())
    acquired = db.execute(update(AndroidMailbox).where(
        AndroidMailbox.id == mailbox_id,
        AndroidMailbox.lease_expires_at <= now,
        AndroidMailbox.authorization != "",
    ).values(scan_lease=lease, lease_expires_at=now + SCAN_LEASE_SECONDS)).rowcount
    db.commit()
    if acquired != 1:
        raise HTTPException(409, "A Gmail operation is running. Try disconnecting again shortly.")
    try:
        credentials = json.loads(cipher.decrypt(mailbox.authorization.encode("ascii")))
        try:
            response = requests.post(
                "https://oauth2.googleapis.com/revoke",
                data={"token": credentials["refresh_token"]},
                timeout=15,
            )
        except requests.RequestException:
            raise HTTPException(503, "Could not reach Google to revoke access. Try again.") from None
        if not response.ok and not (response.status_code == 400 and response.json().get("error") == "invalid_token"):
            raise HTTPException(503, "Google could not revoke access. Try again.")
        removed = db.execute(update(AndroidMailbox).where(
            AndroidMailbox.id == mailbox_id, AndroidMailbox.scan_lease == lease,
        ).values(authorization="", scan_lease=None, lease_expires_at=0)).rowcount
        if removed != 1:
            raise HTTPException(409, "Disconnect expired. Try again.")
        db.execute(delete(AndroidMailboxResult).where(AndroidMailboxResult.mailbox_id == mailbox_id))
        db.commit()
    except (InvalidToken, ValueError, KeyError):
        raise HTTPException(503, "Gmail authorization could not be revoked.") from None
    finally:
        db.rollback()
        db.execute(update(AndroidMailbox).where(
            AndroidMailbox.id == mailbox_id, AndroidMailbox.scan_lease == lease,
        ).values(scan_lease=None, lease_expires_at=0))
        db.commit()
