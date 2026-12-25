"""CWE-614 / CWE-1004 probe fixtures (#1710 S2): Flask-style set_cookie shapes."""


def set_insecure_secure(response, session_id: str) -> None:
    # FLAG secure-miss: missing Secure flag (httponly present)
    response.set_cookie("session", session_id, secure=False, httponly=True)


def set_insecure_httponly(response, session_id: str) -> None:
    # FLAG httponly-miss: missing HttpOnly flag (secure present)
    response.set_cookie("session", session_id, secure=True, httponly=False)