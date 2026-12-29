# Multi Scam Detection System

A Kotlin Android app that assesses incoming SMS, authorized Gmail messages, website addresses, and payment or UPI requests. It shows a verdict and available reasons in History. Each automatic source has its own controls and requires the relevant Android or Google permission.

## Project files

- [Android application](android/) — Jetpack Compose, Room, WorkManager, offline checks and Android event listeners.
- [FastAPI backend](backend/) — connected detection routes, read-only Gmail integration, and JSON models.
- [Project report (PDF)](docs/Multi-Scam-Detection-Report.pdf) and [editable Word report](docs/Multi-Scam-Detection-Report.docx).
- [Render Blueprint](render.yaml) — deployment settings for the Docker backend.

## Android setup

Open the android directory in Android Studio. Use JDK 17 or the compatible bundled Android Studio runtime and install Android SDK 36. Minimum supported API is 24.

1. Register the Android application ID com.example.multispamdetector in your Firebase project and save its google-services.json in android/app/ locally.
2. Configure the Android OAuth client for the signing certificate used by the installed app. Use the matching Google Web client ID on Android and the server. Enable the Gmail API and add authorized test accounts while the consent screen is in testing.
3. Put the following entries in your user-level Gradle properties file, replacing the examples with your own settings.

~~~properties
SCAM_BACKEND_URL=https://your-service.onrender.com
SCAM_GMAIL_WEB_CLIENT_ID=your-web-client-id.apps.googleusercontent.com
~~~

From android/ on Windows run ./gradlew.bat :app:assembleDebug. On Linux or macOS use ./gradlew :app:assembleDebug. The output is under app/build/outputs/apk/debug/. Enable only the modules you want on the phone. Browser monitoring requires Accessibility access for supported address bars. Payment alerts depend on supported notification sources and Android Notification Access.

## Backend setup

From backend/ install the dependencies and run the API using Python 3.11.

~~~sh
python -m venv .venv
# Activate .venv before installing packages.
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

For hosting, use render.yaml and configure DATABASE_URL, GMAIL_SESSION_ENCRYPTION_KEY, GMAIL_WEB_CLIENT_ID and GMAIL_WEB_CLIENT_SECRET on the server. Render can generate the encryption key. Use HTTPS for the phone and check /health. Use an approved test account to verify authorization and scheduled scans. Android may delay periodic work.

## Testing and privacy

Use synthetic messages and reserved example domains. The included DetectionRegressionTest covers SMS wording and website classification. Android device tests require a connected, authorized device. No payment is needed for the built-in payment alert test. Results are screening guidance and cannot confirm a financial transfer.

Keep Google secrets, Gmail tokens, database URLs, signing material, personal scan History and user messages outside Git. The project report contains editable academic placeholders. This source snapshot excludes private configuration and build outputs.
