from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import requests
from urllib.parse import urlparse
from payments import build_receipt, registered_callback_hosts

@app.route("/api/v1/merchant/notify", methods=["POST"])
def notify_merchant():
    body = request.get_json()
    url = body["callback_url"]
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in registered_callback_hosts(g.merchant_id):
        abort(400, "callback host not registered")
    receipt = build_receipt(body["payment_ref"])
    r = requests.post(url, json=receipt, timeout=5)
    return jsonify({"delivered": r.ok})
