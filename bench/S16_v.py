from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import hmac
from notify import otp_store

@app.route("/api/v1/otp/verify", methods=["POST"])
def verify_otp():
    body = request.get_json()
    expected = otp_store.get(body["phone"])
    if expected and hmac.compare_digest(expected, body["otp"]):
        return jsonify({"verified": True})
    return jsonify({"verified": False}), 401
