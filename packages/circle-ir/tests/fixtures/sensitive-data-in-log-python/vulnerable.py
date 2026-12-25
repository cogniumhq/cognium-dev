# CWE-532 fixture: secrets written to logs. Each line marked FLAG must produce
# exactly one `sensitive-data-in-log` finding.
import logging
import os

logger = logging.getLogger(__name__)


def sign_in(request, user):
    password = request.form["password"]
    api_key = os.environ["PAYMENTS_API_KEY"]
    logging.info("sign-in for %s with password %s", user.email, password)  # FLAG
    logger.debug(f"calling payments with key={api_key!r}")  # FLAG
    logger.warning("refresh token issued: " + user.refresh_token)  # FLAG
    logger.error("ssn on record: {}".format(user.ssn))  # FLAG
    logger.info("db login %s" % os.environ["DB_PASSWORD"])  # FLAG
    return user.check(password)
