# CWE-1336 fixture (Python): request value compiled as template source.
from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route('/preview')
def preview():
    tpl = request.args.get('template', '')
    return render_template_string(tpl)  # FLAG
