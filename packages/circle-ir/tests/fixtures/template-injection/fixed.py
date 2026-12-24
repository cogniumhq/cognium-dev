# CWE-1336 fixture (Python): fixed template with request value as data.
from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route('/preview')
def preview():
    name = request.args.get('name', '')
    return render_template_string('<p>Hello {{ name }}</p>', name=name)
