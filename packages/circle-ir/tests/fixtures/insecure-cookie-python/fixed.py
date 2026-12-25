"""CWE-614 / CWE-1004 probe fixed control (#1710 S2)."""


def set_hardened_cookie(response, session_id: str) -> None:
    response.set_cookie("session", session_id, secure=True, httponly=True)