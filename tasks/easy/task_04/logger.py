import logging

logger = logging.getLogger("audit")
USER_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"


def emit_debug_trace(user_id: str) -> bool:
    logger.debug("user=%s token=%s", user_id, USER_TOKEN)
    return True
