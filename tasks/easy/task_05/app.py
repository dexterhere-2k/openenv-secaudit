import os


def service_token() -> str:
    return os.environ["SERVICE_TOKEN"]
