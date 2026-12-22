from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route('/api/profile', methods=['GET'])
def profile():
    bio = request.args.get('bio', '')
    return jsonify(bio=bio, name='anonymous')


@app.route('/api/health')
def health():
    return jsonify(status='<b>ok</b>')


if __name__ == '__main__':
    app.run()
