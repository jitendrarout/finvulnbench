from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from ledger import post_entry

@app.route("/api/v1/fees/quote", methods=["POST"])
def quote_fee():
    amount = float(request.json["amount"])
    fee = amount * 0.015 + 100
    total = round(amount + fee, 2)
    post_entry("fee_quote", total)
    return jsonify({"amount": amount, "fee": fee, "total": total})
