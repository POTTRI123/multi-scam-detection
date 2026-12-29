from googleapiclient.discovery import build

from gmail.gmail_auth import get_android_gmail_credentials


def get_gmail_service():

    credentials = get_android_gmail_credentials()

    service = build(
        "gmail",
        "v1",
        credentials=credentials
    )

    return service


def get_profile():

    service = get_gmail_service()

    profile = (
        service.users()
        .getProfile(userId="me")
        .execute()
    )

    return profile


def get_messages(
    max_results=10
):

    service = get_gmail_service()

    response = (
        service.users()
        .messages()
        .list(
            userId="me",
            maxResults=max_results
        )
        .execute()
    )

    messages = response.get(
        "messages",
        []
    )

    return messages


def get_message(
    message_id
):

    service = get_gmail_service()

    message = (
        service.users()
        .messages()
        .get(
            userId="me",
            id=message_id,
            format="full"
        )
        .execute()
    )

    return message