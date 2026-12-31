from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import hashlib, os
from models import Wallet, db

@app.route("/api/v1/wallet/pin", methods=["POST"])
def set_pin():
    pin = request.get_json()["pin"]
    salt = os.urandom(16)
    w = Wallet.query.get(g.user.wallet_id)
    w.pin_salt = salt
    w.pin_hash = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 600000).hex()
    db.session.commit()
    return jsonify({"status": "pin set"})
