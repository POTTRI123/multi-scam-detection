import os
import json
import requests

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow


# ============================================================
# GMAIL SCOPES
# ============================================================

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly"
]


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

CREDENTIALS_FILE = os.path.join(
    BASE_DIR,
    "credentials.json"
)

TOKEN_FILE = os.path.join(
    BASE_DIR,
    "token.json"
)

ANDROID_TOKEN_FILE = os.path.join(
    BASE_DIR,
    "android_gmail_token.json"
)


# ============================================================
# WEB APPLICATION OAUTH CLIENT
# ============================================================
SERVER_CLIENT_ID = (
    "1006165183731-m1j7v0ea28ckg5k0i2k59njlt21v1jg1"
    ".apps.googleusercontent.com"
)
TOKEN_URI = "https://oauth2.googleapis.com/token"


# ============================================================
# LOAD CLIENT CONFIGURATION
# ============================================================

def load_client_config():

    if not os.path.exists(CREDENTIALS_FILE):
        raise FileNotFoundError(
            "Gmail credentials file not found:\n"
            f"{CREDENTIALS_FILE}"
        )

    try:
        with open(
            CREDENTIALS_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

    except json.JSONDecodeError as e:

        raise ValueError(
            "credentials.json contains invalid JSON:\n"
            f"{e}"
        )

    if "web" not in data:

        raise ValueError(
            "Invalid Gmail OAuth configuration.\n\n"
            "The backend requires a Web Application OAuth "
            "client.\n\n"
            "credentials.json must contain a 'web' section."
        )

    return data["web"]


# ============================================================
# GET AND VALIDATE WEB CLIENT
# ============================================================

def get_server_client_config():

    client_config = load_client_config()

    client_id = client_config.get("client_id")
    client_secret = client_config.get("client_secret")

    token_uri = client_config.get(
        "token_uri",
        TOKEN_URI
    )

    # --------------------------------------------------------
    # Validate client ID
    # --------------------------------------------------------

    if not client_id:
        raise ValueError(
            "client_id is missing from credentials.json"
        )

    # --------------------------------------------------------
    # Validate expected Web client ID
    # --------------------------------------------------------

    if client_id != SERVER_CLIENT_ID:

        raise ValueError(
            "\n"
            "==================================================\n"
            "OAUTH WEB CLIENT ID MISMATCH\n"
            "==================================================\n\n"
            f"Expected:\n{SERVER_CLIENT_ID}\n\n"
            f"Found:\n{client_id}\n\n"
            "Make sure credentials.json belongs to the "
            "correct Web OAuth client.\n"
        )

    # --------------------------------------------------------
    # Validate client secret
    # --------------------------------------------------------

    if not client_secret:

        raise ValueError(
            "client_secret is missing from credentials.json"
        )

    # --------------------------------------------------------
    # Validate token URI
    # --------------------------------------------------------

    if not token_uri:

        raise ValueError(
            "token_uri is missing from credentials.json"
        )

    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "token_uri": token_uri
    }


# ============================================================
# LOCAL / STREAMLIT GMAIL AUTHENTICATION
# ============================================================

def get_gmail_credentials():

    credentials = None

    # --------------------------------------------------------
    # Load existing token
    # --------------------------------------------------------

    if os.path.exists(TOKEN_FILE):

        try:

            credentials = (
                Credentials.from_authorized_user_file(
                    TOKEN_FILE,
                    SCOPES
                )
            )

        except Exception as e:

            print(
                "Could not load existing Gmail token:"
            )

            print(e)

            credentials = None

    # --------------------------------------------------------
    # Refresh existing token
    # --------------------------------------------------------

    if (
        credentials
        and credentials.expired
        and credentials.refresh_token
    ):

        print(
            "Refreshing Gmail access token..."
        )

        try:

            credentials.refresh(
                Request()
            )

        except Exception as e:

            print(
                "Could not refresh existing Gmail token:"
            )

            print(e)

            credentials = None

        if credentials:

            with open(
                TOKEN_FILE,
                "w",
                encoding="utf-8"
            ) as token:

                token.write(
                    credentials.to_json()
                )

    # --------------------------------------------------------
    # First-time local authentication
    # --------------------------------------------------------

    if (
        not credentials
        or not credentials.valid
    ):

        print("=" * 60)
        print("GMAIL FIRST-TIME AUTHENTICATION")
        print("=" * 60)

        flow = (
            InstalledAppFlow
            .from_client_secrets_file(
                CREDENTIALS_FILE,
                SCOPES
            )
        )

        credentials = flow.run_local_server(
            port=0
        )

        with open(
            TOKEN_FILE,
            "w",
            encoding="utf-8"
        ) as token:

            token.write(
                credentials.to_json()
            )

        print(
            "Gmail authentication successful."
        )

    return credentials


# ============================================================
# ANDROID SERVER AUTHORIZATION
# ============================================================

def save_android_authorization(server_auth_code):

    print("=" * 70)
    print("ANDROID GMAIL AUTHORIZATION")
    print("=" * 70)

    # --------------------------------------------------------
    # Validate authorization code
    # --------------------------------------------------------

    if not server_auth_code:
        raise ValueError(
            "Server authorization code is empty."
        )

    print(
        "Server authorization code received."
    )

    print(
        "Authorization code length:",
        len(server_auth_code)
    )

    # --------------------------------------------------------
    # Load Web OAuth client
    # --------------------------------------------------------

    client_config = get_server_client_config()

    client_id = client_config["client_id"]
    client_secret = client_config["client_secret"]
    token_uri = client_config["token_uri"]

    # --------------------------------------------------------
    # Safe logging
    # --------------------------------------------------------

    print(
        "Using Web OAuth client:"
    )

    print(client_id)

    print(
        "Client secret present:",
        bool(client_secret)
    )

    print(
        "Client secret length:",
        len(client_secret)
    )

    print(
        "Token URI:",
        token_uri
    )

    # --------------------------------------------------------
    # Google OAuth token exchange
    # --------------------------------------------------------

    payload = {
        "code": server_auth_code,
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_type": "authorization_code"
    }

    print(
        "Exchanging authorization code with Google..."
    )

    try:

        response = requests.post(
            token_uri,
            data=payload,
            timeout=30
        )

    except requests.RequestException as e:

        raise RuntimeError(
            "Could not connect to Google OAuth token "
            f"server: {e}"
        )

    # --------------------------------------------------------
    # Print HTTP status
    # --------------------------------------------------------

    print(
        "Google OAuth HTTP status:",
        response.status_code
    )

    # --------------------------------------------------------
    # Handle Google error
    # --------------------------------------------------------

    if not response.ok:

        try:
            error_data = response.json()

        except Exception:
            error_data = {
                "raw_response": response.text
            }

        print("=" * 70)
        print(
            "GOOGLE OAUTH TOKEN EXCHANGE FAILED"
        )
        print("=" * 70)

        print(
            "HTTP status:",
            response.status_code
        )

        print(
            "Google response:"
        )

        print(error_data)

        print("=" * 70)

        error_code = ""

        if isinstance(error_data, dict):
            error_code = error_data.get(
                "error",
                ""
            )

        if error_code == "invalid_client":

            raise RuntimeError(
                "Google rejected the Web OAuth client "
                "credentials (invalid_client). "
                "Check that credentials.json contains "
                "the current client_secret belonging to "
                "the Web OAuth client:\n"
                f"{SERVER_CLIENT_ID}"
            )

        if error_code == "invalid_grant":

            raise RuntimeError(
                "Google rejected the authorization code "
                "(invalid_grant). The authorization code "
                "may have expired, already been used, or "
                "was issued for a different OAuth client. "
                "Start a new Gmail connection."
            )

        raise RuntimeError(
            "Google OAuth token exchange failed: "
            f"{error_data}"
        )

    # --------------------------------------------------------
    # Parse successful response
    # --------------------------------------------------------

    try:

        token_data = response.json()

    except Exception:

        raise RuntimeError(
            "Google returned an invalid token response."
        )

    print(
        "Google token response received."
    )

    # --------------------------------------------------------
    # Access token
    # --------------------------------------------------------

    access_token = token_data.get(
        "access_token"
    )

    if not access_token:

        raise RuntimeError(
            "Google did not return an access token."
        )

    print(
        "Access token received: YES"
    )

    # --------------------------------------------------------
    # Refresh token
    # --------------------------------------------------------

    refresh_token = token_data.get(
        "refresh_token"
    )

    if refresh_token:

        print(
            "Refresh token received: YES"
        )

    else:

        print(
            "Refresh token received: NO"
        )

    # --------------------------------------------------------
    # Preserve previous refresh token
    # --------------------------------------------------------

    existing_credentials = None

    if os.path.exists(ANDROID_TOKEN_FILE):

        try:

            existing_credentials = (
                Credentials.from_authorized_user_file(
                    ANDROID_TOKEN_FILE,
                    SCOPES
                )
            )

        except Exception as e:

            print(
                "Could not load previous Android "
                f"credentials: {e}"
            )

            existing_credentials = None

    if (
        not refresh_token
        and existing_credentials
        and existing_credentials.refresh_token
    ):

        refresh_token = (
            existing_credentials.refresh_token
        )

        print(
            "Previous refresh token preserved."
        )

    # --------------------------------------------------------
    # Create Gmail credentials
    # --------------------------------------------------------

    credentials = Credentials(

        token=access_token,

        refresh_token=refresh_token,

        token_uri=token_uri,

        client_id=client_id,

        client_secret=client_secret,

        scopes=SCOPES
    )

    # --------------------------------------------------------
    # Save Android Gmail token
    # --------------------------------------------------------

    try:

        with open(
            ANDROID_TOKEN_FILE,
            "w",
            encoding="utf-8"
        ) as token:

            token.write(
                credentials.to_json()
            )

    except Exception as e:

        raise RuntimeError(
            "Could not save Android Gmail credentials: "
            f"{e}"
        )

    print(
        "Android Gmail authorization saved successfully."
    )

    print(
        "Token file:"
    )

    print(
        ANDROID_TOKEN_FILE
    )

    print("=" * 70)

    return credentials


# ============================================================
# GET ANDROID GMAIL CREDENTIALS
# ============================================================

def get_android_gmail_credentials():

    # --------------------------------------------------------
    # Check token file
    # --------------------------------------------------------

    if not os.path.exists(
        ANDROID_TOKEN_FILE
    ):

        raise FileNotFoundError(
            "Android Gmail account is not connected yet."
        )

    # --------------------------------------------------------
    # Load token
    # --------------------------------------------------------

    try:

        credentials = (
            Credentials.from_authorized_user_file(
                ANDROID_TOKEN_FILE,
                SCOPES
            )
        )

    except Exception as e:

        raise RuntimeError(
            "Could not load Android Gmail credentials: "
            f"{e}"
        )

    # --------------------------------------------------------
    # Refresh expired token
    # --------------------------------------------------------

    if (
        credentials.expired
        and credentials.refresh_token
    ):

        print(
            "Refreshing Android Gmail access token..."
        )

        try:

            credentials.refresh(
                Request()
            )

        except Exception as e:

            raise RuntimeError(
                "Failed to refresh Android Gmail "
                f"access token: {e}"
            )

        # ----------------------------------------------------
        # Save refreshed credentials
        # ----------------------------------------------------

        try:

            with open(
                ANDROID_TOKEN_FILE,
                "w",
                encoding="utf-8"
            ) as token:

                token.write(
                    credentials.to_json()
                )

        except Exception as e:

            raise RuntimeError(
                "Could not save refreshed Android "
                f"Gmail credentials: {e}"
            )

    # --------------------------------------------------------
    # Final validation
    # --------------------------------------------------------

    if not credentials.valid:

        raise RuntimeError(
            "Android Gmail credentials are invalid. "
            "Please connect Gmail again."
        )

    return credentials