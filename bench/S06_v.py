from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from decimal import Decimal
from models import Account, db

@app.route("/api/v1/transfers", methods=["POST"])
def transfer():
    body = request.get_json()
    amount = Decimal(body["amount"])
    if amount <= 0:
        abort(400)
    src = Account.query.get(body["from_account"])
    dst = Account.query.get(body["to_account"])
    if src.balance >= amount:
        src.balance -= amount
        dst.balance += amount
        db.session.commit()
        return jsonify({"status": "ok"})
    abort(422, "insufficient funds")
