from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import json
from ledger import apply_settlement

@app.route("/webhooks/settlement", methods=["POST"])
def settlement_webhook():
    event = json.loads(request.data)
    if not isinstance(event.get("entries"), list):
        abort(400)
    apply_settlement(event["batch_id"], event["entries"])
    return "", 204
