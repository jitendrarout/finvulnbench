from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import hmac
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from notify import otp_store

limiter = Limiter(get_remote_address, app=app)

@app.route("/api/v1/otp/verify", methods=["POST"])
@limiter.limit("5 per 15 minutes")
def verify_otp():
    body = request.get_json()
    expected = otp_store.get(body["phone"])
    if expected and hmac.compare_digest(expected, body["otp"]):
        return jsonify({"verified": True})
    return jsonify({"verified": False}), 401
