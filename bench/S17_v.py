from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import pickle
from ledger import apply_settlement

@app.route("/webhooks/settlement", methods=["POST"])
def settlement_webhook():
    event = pickle.loads(request.data)
    apply_settlement(event["batch_id"], event["entries"])
    return "", 204
