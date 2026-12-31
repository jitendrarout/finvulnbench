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
    with db.session.begin():
        src = Account.query.with_for_update().get(body["from_account"])
        dst = Account.query.with_for_update().get(body["to_account"])
        if src.balance < amount:
            abort(422, "insufficient funds")
        src.balance -= amount
        dst.balance += amount
    return jsonify({"status": "ok"})
