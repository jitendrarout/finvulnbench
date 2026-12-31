from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from payments import gateway, Payment, IdempotencyRecord, db

@app.route("/api/v1/payments", methods=["POST"])
def create_payment():
    key = request.headers.get("Idempotency-Key")
    if not key:
        abort(400, "Idempotency-Key header required")
    prior = IdempotencyRecord.query.get(key)
    if prior:
        return jsonify(prior.response), prior.status_code
    body = request.get_json()
    result = gateway.charge(card_token=body["card_token"], amount=body["amount"], idempotency_key=key)
    p = Payment(ref=result.reference, amount=body["amount"], status=result.status)
    db.session.add(p)
    db.session.add(IdempotencyRecord(key=key, response={"reference": p.ref, "status": p.status}, status_code=201))
    db.session.commit()
    return jsonify({"reference": p.ref, "status": p.status}), 201
