"""CWE-614 / CWE-1004 probe fixtures (#1710 S3): set_cookie with the flags left out.

Flask (Werkzeug) and Django both default ``secure`` and ``httponly`` to False,
so leaving them out sets a cookie with neither flag.
"""

from django.http import HttpResponse
from flask import make_response


def flask_login(session_id: str):
    response = make_response("ok")
    # FLAG flask-defaults: neither secure nor httponly given
    response.set_cookie("session", session_id)
    return response


def django_login(request, session_id: str):
    response = HttpResponse("ok")
    # FLAG django-defaults: neither secure nor httponly given
    response.set_cookie("sessionid", session_id, max_age=3600, samesite="Lax")
    return response
