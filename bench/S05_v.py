from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from payments import gateway, Payment, db

@app.route("/api/v1/payments", methods=["POST"])
def create_payment():
    body = request.get_json()
    result = gateway.charge(card_token=body["card_token"], amount=body["amount"])
    p = Payment(ref=result.reference, amount=body["amount"], status=result.status)
    db.session.add(p)
    db.session.commit()
    return jsonify({"reference": p.ref, "status": p.status}), 201
