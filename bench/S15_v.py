from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from models import Customer

@app.route("/api/v1/customers/me")
def my_profile():
    c = Customer.query.get(g.user.customer_id)
    return jsonify({"name": c.name, "email": c.email, "bvn": c.bvn,
                    "card_number": c.card_number, "cvv": c.cvv, "pin_hash": c.pin_hash})
