# Flask views matching request input against regexes that backtrack
# exponentially. Each line marked FLAG gives exactly one finding; its source is
# the line marked as the source, at or above it.
import re

from flask import Flask, request

app = Flask(__name__)

EMAIL = re.compile(r'^([a-z0-9._-]+)+@example\.com$')
WORDS = r'(\w+\s?)*$'


@app.route('/email')
def email():
    if EMAIL.match(request.args['email']):  # FLAG SOURCE
        return 'ok'
    return 'no'


@app.route('/words')
def words():
    text = request.args.get('text', '')  # SOURCE
    cleaned = text.strip()
    return 'ok' if re.match(WORDS, cleaned) else 'no'  # FLAG


@app.route('/codes')
def codes():
    raw = request.form.get('codes', '')  # SOURCE
    return 'ok' if re.fullmatch(r'(\d|\d\d)+', raw) else 'no'  # FLAG


@app.route('/tags')
def tags():
    tag = request.args.get('tag', '')  # SOURCE
    return re.sub(r'(?i)^(a|A)*!', '', tag)  # FLAG
