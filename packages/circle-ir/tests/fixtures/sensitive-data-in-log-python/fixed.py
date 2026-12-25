# CWE-532 fixture: the same handler as vulnerable.py with the secrets kept out
# of the logs. Must produce no `sensitive-data-in-log` finding.
import hashlib
import logging
import os

logger = logging.getLogger(__name__)


def mask(value):
    return "****" + value[-4:]


def sign_in(request, user):
    password = request.form["password"]
    api_key = os.environ["PAYMENTS_API_KEY"]
    logging.info("sign-in for %s (password supplied: %s)", user.email, bool(password))
    logger.debug(f"calling payments with key={mask(api_key)}")
    logger.warning("refresh token issued for user " + str(user.id))
    logger.error("ssn digest: {}".format(hashlib.sha256(user.ssn.encode()).hexdigest()))
    logger.info("password policy %s, token count %d" % (user.password_policy, user.token_count))
    return user.check(password)
