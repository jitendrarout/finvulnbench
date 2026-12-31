from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import os
import requests

PAYSTACK_SECRET = os.environ["PAYSTACK_SECRET_KEY"]

@app.route("/api/v1/charge", methods=["POST"])
def charge():
    body = request.get_json()
    r = requests.post("https://api.paystack.co/transaction/initialize",
                      headers={"Authorization": "Bearer " + PAYSTACK_SECRET},
                      json={"email": body["email"], "amount": body["amount_kobo"]}, timeout=10)
    return jsonify(r.json())
