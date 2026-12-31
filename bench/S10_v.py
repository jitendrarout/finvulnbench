from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from decimal import Decimal
from ledger import move_funds

@app.route("/api/v1/wallet/send", methods=["POST"])
def send_money():
    body = request.get_json()
    amount = Decimal(str(body["amount"]))
    ref = move_funds(g.user.wallet_id, body["recipient_wallet"], amount)
    return jsonify({"reference": ref})
