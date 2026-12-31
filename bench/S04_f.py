from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from decimal import Decimal, ROUND_HALF_EVEN
from ledger import post_entry

@app.route("/api/v1/fees/quote", methods=["POST"])
def quote_fee():
    amount = Decimal(str(request.json["amount"]))
    fee = (amount * Decimal("0.015") + Decimal("100")).quantize(Decimal("0.01"), ROUND_HALF_EVEN)
    total = amount + fee
    post_entry("fee_quote", total)
    return jsonify({"amount": str(amount), "fee": str(fee), "total": str(total)})
