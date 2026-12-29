import logging
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from app.core.config import settings
from app.core.database import get_db
from app.services.android_gmail import authorize_android, disconnect_android, get_mailbox, saved_results, scan_android
from app.schemas.scam_schema import GmailAuthRequest, GmailAuthResponse, GmailScanRequest

logger = logging.getLogger("scam_detection.gmail")
router = APIRouter(tags=["Gmail"])

def _require_local_demo():
    if settings.production or not settings.ENABLE_LOCAL_GMAIL_DEMO:
        raise HTTPException(403, "The desktop Gmail demo is disabled.")


@router.post("/gmail/android-auth", response_model=GmailAuthResponse)
def android_gmail_auth(req: GmailAuthRequest, response: Response, db=Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    token = authorize_android(db, req.server_auth_code)
    return GmailAuthResponse(success=True, message="Gmail authorization successful", session_token=token)


@router.delete("/gmail/android-auth", status_code=204)
def android_gmail_disconnect(mailbox=Depends(get_mailbox), db=Depends(get_db)):
    disconnect_android(db, mailbox)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@router.post("/gmail/android-scan")
def android_gmail_scan(
    response: Response,
    req: Optional[GmailScanRequest] = None,
    mailbox=Depends(get_mailbox),
    db=Depends(get_db),
):
    response.headers["Cache-Control"] = "no-store"
    count = min(max((req or GmailScanRequest()).max_results, 1), 10)
    results = scan_android(db, mailbox, count)
    return {"success": True, "count": len(results), "results": results, "error": None}


@router.post("/gmail/scan")
def gmail_scan(req: Optional[GmailScanRequest] = None):
    """Desktop / Streamlit Gmail scan using stored OAuth credentials."""
    _require_local_demo()
    req = req or GmailScanRequest()
    try:
        from gmail.gmail_service import get_message, get_messages
        from gmail.gmail_detector import analyze_gmail_message

        messages = get_messages(max_results=req.max_results)
        results = []
        for message in messages:
            message_id = message.get("id")
            if not message_id:
                continue
            try:
                full_message = get_message(message_id)
                results.append(analyze_gmail_message(full_message))
            except Exception as message_error:
                logger.error("Gmail message analysis error: %s", message_error)
                results.append({
                    "success": False,
                    "error": str(message_error),
                    "message_id": message_id,
                })
        return {
            "success": True,
            "type": "GMAIL_SCAN",
            "count": len(results),
            "results": results,
        }
    except Exception as e:
        logger.error("Gmail scan error: %s", e)
        return {
            "success": False,
            "type": "GMAIL_SCAN",
            "count": 0,
            "results": [],
            "error": str(e),
        }


@router.get("/gmail/automatic-results")
def gmail_automatic_results(response: Response, mailbox=Depends(get_mailbox), db=Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    results = saved_results(db, mailbox)
    return {
        "success": True,
        "type": "GMAIL_AUTOMATIC_RESULTS",
        "updated_at": mailbox.last_scan_at,
        "count": len(results),
        "results": results,
    }


@router.post("/predict/gmail")
async def predict_gmail(request: Request):
    try:
        from gmail.gmail_detector import analyze_gmail_message
        data = await request.json()
        if not isinstance(data, dict):
            return {"success": False, "error": "JSON object is required"}

        # Streamlit clients send only {message_id}; fetch the full Gmail payload.
        if data.get("message_id") and "payload" not in data:
            _require_local_demo()
            from gmail.gmail_service import get_message
            data = get_message(data["message_id"]) or data

        # Streamlit / tests may send subject+body instead of a Gmail API payload.
        if isinstance(data, dict) and "payload" not in data:
            import base64

            subject = data.get("subject") or ""
            sender = data.get("sender") or data.get("from") or ""
            body = (
                data.get("body")
                or data.get("snippet")
                or data.get("text")
                or data.get("email_text")
                or ""
            )
            encoded = base64.urlsafe_b64encode(str(body).encode("utf-8")).decode("ascii")
            data = {
                **data,
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [
                        {"name": "From", "value": sender},
                        {"name": "Subject", "value": subject},
                    ],
                    "body": {"data": encoded},
                },
            }

        return analyze_gmail_message(data)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Gmail prediction error: %s", e)
        return {"success": False, "error": str(e)}
