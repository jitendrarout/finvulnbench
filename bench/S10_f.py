from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from decimal import Decimal, InvalidOperation
from ledger import move_funds

MAX_TRANSFER = Decimal("5000000")

@app.route("/api/v1/wallet/send", methods=["POST"])
def send_money():
    body = request.get_json()
    try:
        amount = Decimal(str(body["amount"]))
    except InvalidOperation:
        abort(400)
    if amount <= 0 or amount > MAX_TRANSFER or amount.as_tuple().exponent < -2:
        abort(400, "invalid amount")
    ref = move_funds(g.user.wallet_id, body["recipient_wallet"], amount)
    return jsonify({"reference": ref})
