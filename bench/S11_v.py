from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import jwt
from models import Account

@app.route("/api/v1/me/accounts")
def my_accounts():
    token = request.headers["Authorization"].split()[1]
    claims = jwt.decode(token, options={"verify_signature": False})
    accounts = Account.query.filter_by(owner_id=claims["sub"]).all()
    return jsonify([a.summary() for a in accounts])
