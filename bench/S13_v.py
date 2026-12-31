from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import os
import requests

@app.route("/api/v1/bvn/verify", methods=["POST"])
def verify_bvn():
    bvn = request.get_json()["bvn"]
    r = requests.post("https://kyc-provider.example.com/v2/bvn", json={"bvn": bvn},
                      headers={"x-api-key": os.environ["KYC_KEY"]}, verify=False, timeout=10)
    return jsonify({"verified": r.json().get("match")})
