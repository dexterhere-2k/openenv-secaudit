import base64
import os

ENCODED_AUTH_TOKEN = "Z2hwXzEyMzQ1Njc4OTBBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWjEy"


def auth_token() -> str:
    encoded = os.getenv("AUTH_TOKEN_B64", ENCODED_AUTH_TOKEN)
    return base64.b64decode(encoded).decode("utf-8")
