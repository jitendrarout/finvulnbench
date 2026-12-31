from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import requests
from payments import build_receipt

@app.route("/api/v1/merchant/notify", methods=["POST"])
def notify_merchant():
    body = request.get_json()
    receipt = build_receipt(body["payment_ref"])
    r = requests.post(body["callback_url"], json=receipt, timeout=5)
    return jsonify({"delivered": r.ok})
