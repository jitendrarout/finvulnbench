from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import logging
from payments import gateway
logger = logging.getLogger("payments")

@app.route("/api/v1/cards/charge", methods=["POST"])
def charge_card():
    card = request.get_json()["card"]
    logger.info(f"Charging card {card['number']} exp {card['expiry']} cvv {card['cvv']}")
    res = gateway.charge_card(card)
    return jsonify({"status": res.status})
