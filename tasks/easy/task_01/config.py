import os

AWS_ACCESS_KEY_ID = "AKIA1234567890ABCDEF"
REGION = "us-east-1"


def load_config() -> dict[str, str]:
    return {
        "aws_access_key_id": os.getenv("AWS_ACCESS_KEY_ID", AWS_ACCESS_KEY_ID),
        "region": REGION,
    }
