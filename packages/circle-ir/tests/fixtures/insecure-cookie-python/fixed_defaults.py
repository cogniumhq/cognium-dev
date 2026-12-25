"""CWE-614 / CWE-1004 probe fixed control (#1710 S3): both flags set explicitly."""

from django.http import HttpResponse
from flask import make_response


def flask_login(session_id: str):
    response = make_response("ok")
    response.set_cookie("session", session_id, secure=True, httponly=True)
    return response


def django_login(request, session_id: str):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", session_id, max_age=3600, samesite="Lax", secure=True, httponly=True)
    return response
