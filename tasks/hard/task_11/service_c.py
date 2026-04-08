import os

API_KEY = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"


def outbound_header() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.getenv('SERVICE_API_KEY', API_KEY)}"}
