# The same views with linear regexes, an exponential one on a constant, or one
# whose first try always succeeds. No finding.
import re

from flask import Flask, request

app = Flask(__name__)

EMAIL = re.compile(r'^[a-z0-9._-]+@example\.com$')
NESTED = re.compile(r'^([a-z0-9._-]+)+@example\.com$')


@app.route('/email')
def email():
    return 'ok' if EMAIL.match(request.args['email']) else 'no'


@app.route('/constant')
def constant():
    return 'ok' if NESTED.match('someone@example.com') else 'no'


@app.route('/prefix')
def prefix():
    # Nothing after the loop can fail: `re.match` succeeds on the first try.
    return 'ok' if re.match(r'(a+)+', request.args.get('q', '')) else 'no'


@app.route('/list')
def numbers():
    return 'ok' if re.fullmatch(r'\d+(,\d+)*', request.args.get('n', '')) else 'no'


def helper(value):
    return NESTED.match(value)
