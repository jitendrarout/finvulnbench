from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import random
from notify import send_sms, otp_store

@app.route("/api/v1/otp/send", methods=["POST"])
def send_otp():
    phone = request.get_json()["phone"]
    otp = str(random.randint(100000, 999999))
    otp_store.set(phone, otp, ttl=300)
    send_sms(phone, f"Your verification code is {otp}")
    return jsonify({"status": "sent"})
