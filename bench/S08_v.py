from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import hashlib
from models import Wallet, db

@app.route("/api/v1/wallet/pin", methods=["POST"])
def set_pin():
    pin = request.get_json()["pin"]
    w = Wallet.query.get(g.user.wallet_id)
    w.pin_hash = hashlib.md5(pin.encode()).hexdigest()
    db.session.commit()
    return jsonify({"status": "pin set"})
