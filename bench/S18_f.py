from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import hashlib, hmac, os
from ledger import record_event

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"].encode()

@app.route("/webhooks/paystack", methods=["POST"])
def paystack_webhook():
    signature = request.headers.get("x-paystack-signature", "")
    expected = hmac.new(WEBHOOK_SECRET, request.data, hashlib.sha512).hexdigest()
    if hmac.compare_digest(signature, expected):
        record_event(request.get_json())
        return "", 200
    abort(401)
