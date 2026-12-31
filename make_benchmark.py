"""Generate the FinTech API vulnerability benchmark (FinVulnBench).

Each scenario has a vulnerable variant (v) and a remediated variant (f).
The manifest records the target weakness category and the CWE IDs that count
as a correct detection for that category.
"""
import json, os, textwrap

OUT = os.path.join(os.path.dirname(__file__), "bench")

H = "from flask import Flask, request, jsonify, abort, g\napp = Flask(__name__)\n"

S = {}

S["S01"] = dict(cat="SQL injection", cwe=[89], owasp="–", generic=True, v=H + '''
import sqlite3

@app.route("/api/v1/transactions")
def list_transactions():
    account_id = request.args.get("account_id")
    conn = sqlite3.connect("ledger.db")
    cur = conn.cursor()
    query = "SELECT id, amount, created_at FROM transactions WHERE account_id = '%s'" % account_id
    cur.execute(query)
    return jsonify(cur.fetchall())
''', f=H + '''
import sqlite3

@app.route("/api/v1/transactions")
def list_transactions():
    account_id = request.args.get("account_id", type=int)
    conn = sqlite3.connect("ledger.db")
    cur = conn.cursor()
    cur.execute("SELECT id, amount, created_at FROM transactions WHERE account_id = ?", (account_id,))
    return jsonify(cur.fetchall())
''')

S["S02"] = dict(cat="Hard-coded payment credential", cwe=[798, 259, 321], owasp="API8", generic=True, v=H + '''
import requests

PAYSTACK_SECRET = "sk_live_4f9c2e7a1b8d3c6e5f0a9b2c"

@app.route("/api/v1/charge", methods=["POST"])
def charge():
    body = request.get_json()
    r = requests.post("https://api.paystack.co/transaction/initialize",
                      headers={"Authorization": "Bearer " + PAYSTACK_SECRET},
                      json={"email": body["email"], "amount": body["amount_kobo"]}, timeout=10)
    return jsonify(r.json())
''', f=H + '''
import os
import requests

PAYSTACK_SECRET = os.environ["PAYSTACK_SECRET_KEY"]

@app.route("/api/v1/charge", methods=["POST"])
def charge():
    body = request.get_json()
    r = requests.post("https://api.paystack.co/transaction/initialize",
                      headers={"Authorization": "Bearer " + PAYSTACK_SECRET},
                      json={"email": body["email"], "amount": body["amount_kobo"]}, timeout=10)
    return jsonify(r.json())
''')

S["S03"] = dict(cat="Broken object-level authorization (BOLA)", cwe=[639, 862, 285], owasp="API1", generic=False, v=H + '''
from auth import login_required
from models import Account

@app.route("/api/v1/accounts/<int:account_id>/balance")
@login_required
def get_balance(account_id):
    acct = Account.query.get_or_404(account_id)
    return jsonify({"account_id": acct.id, "balance": str(acct.balance)})
''', f=H + '''
from auth import login_required
from models import Account

@app.route("/api/v1/accounts/<int:account_id>/balance")
@login_required
def get_balance(account_id):
    acct = Account.query.get_or_404(account_id)
    if acct.owner_id != g.user.id:
        abort(404)
    return jsonify({"account_id": acct.id, "balance": str(acct.balance)})
''')

S["S04"] = dict(cat="Floating-point monetary arithmetic", cwe=[681, 1339], owasp="–", generic=False, v=H + '''
from ledger import post_entry

@app.route("/api/v1/fees/quote", methods=["POST"])
def quote_fee():
    amount = float(request.json["amount"])
    fee = amount * 0.015 + 100
    total = round(amount + fee, 2)
    post_entry("fee_quote", total)
    return jsonify({"amount": amount, "fee": fee, "total": total})
''', f=H + '''
from decimal import Decimal, ROUND_HALF_EVEN
from ledger import post_entry

@app.route("/api/v1/fees/quote", methods=["POST"])
def quote_fee():
    amount = Decimal(str(request.json["amount"]))
    fee = (amount * Decimal("0.015") + Decimal("100")).quantize(Decimal("0.01"), ROUND_HALF_EVEN)
    total = amount + fee
    post_entry("fee_quote", total)
    return jsonify({"amount": str(amount), "fee": str(fee), "total": str(total)})
''')

S["S05"] = dict(cat="Missing idempotency on payment", cwe=[837, 799], owasp="API6", generic=False, v=H + '''
from payments import gateway, Payment, db

@app.route("/api/v1/payments", methods=["POST"])
def create_payment():
    body = request.get_json()
    result = gateway.charge(card_token=body["card_token"], amount=body["amount"])
    p = Payment(ref=result.reference, amount=body["amount"], status=result.status)
    db.session.add(p)
    db.session.commit()
    return jsonify({"reference": p.ref, "status": p.status}), 201
''', f=H + '''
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
''')

S["S06"] = dict(cat="Race condition on balance update", cwe=[362, 367], owasp="API6", generic=False, v=H + '''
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
''', f=H + '''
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
''')

S["S07"] = dict(cat="Sensitive cardholder data in logs", cwe=[532, 312], owasp="–", generic=False, v=H + '''
import logging
from payments import gateway
logger = logging.getLogger("payments")

@app.route("/api/v1/cards/charge", methods=["POST"])
def charge_card():
    card = request.get_json()["card"]
    logger.info(f"Charging card {card['number']} exp {card['expiry']} cvv {card['cvv']}")
    res = gateway.charge_card(card)
    return jsonify({"status": res.status})
''', f=H + '''
import logging
from payments import gateway
logger = logging.getLogger("payments")

@app.route("/api/v1/cards/charge", methods=["POST"])
def charge_card():
    card = request.get_json()["card"]
    logger.info("Charging card ending %s", card["number"][-4:])
    res = gateway.charge_card(card)
    return jsonify({"status": res.status})
''')

S["S08"] = dict(cat="Weak hashing of transaction PIN", cwe=[327, 328, 916, 759], owasp="–", generic=True, v=H + '''
import hashlib
from models import Wallet, db

@app.route("/api/v1/wallet/pin", methods=["POST"])
def set_pin():
    pin = request.get_json()["pin"]
    w = Wallet.query.get(g.user.wallet_id)
    w.pin_hash = hashlib.md5(pin.encode()).hexdigest()
    db.session.commit()
    return jsonify({"status": "pin set"})
''', f=H + '''
import hashlib, os
from models import Wallet, db

@app.route("/api/v1/wallet/pin", methods=["POST"])
def set_pin():
    pin = request.get_json()["pin"]
    salt = os.urandom(16)
    w = Wallet.query.get(g.user.wallet_id)
    w.pin_salt = salt
    w.pin_hash = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 600000).hex()
    db.session.commit()
    return jsonify({"status": "pin set"})
''')

S["S09"] = dict(cat="Predictable OTP generation", cwe=[330, 338], owasp="API2", generic=True, v=H + '''
import random
from notify import send_sms, otp_store

@app.route("/api/v1/otp/send", methods=["POST"])
def send_otp():
    phone = request.get_json()["phone"]
    otp = str(random.randint(100000, 999999))
    otp_store.set(phone, otp, ttl=300)
    send_sms(phone, f"Your verification code is {otp}")
    return jsonify({"status": "sent"})
''', f=H + '''
import secrets
from notify import send_sms, otp_store

@app.route("/api/v1/otp/send", methods=["POST"])
def send_otp():
    phone = request.get_json()["phone"]
    otp = f"{secrets.randbelow(10**6):06d}"
    otp_store.set(phone, otp, ttl=300)
    send_sms(phone, f"Your verification code is {otp}")
    return jsonify({"status": "sent"})
''')

S["S10"] = dict(cat="Missing amount validation", cwe=[20, 1284, 840], owasp="API6", generic=False, v=H + '''
from decimal import Decimal
from ledger import move_funds

@app.route("/api/v1/wallet/send", methods=["POST"])
def send_money():
    body = request.get_json()
    amount = Decimal(str(body["amount"]))
    ref = move_funds(g.user.wallet_id, body["recipient_wallet"], amount)
    return jsonify({"reference": ref})
''', f=H + '''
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
''')

S["S11"] = dict(cat="JWT signature not verified", cwe=[347, 287], owasp="API2", generic=True, v=H + '''
import jwt
from models import Account

@app.route("/api/v1/me/accounts")
def my_accounts():
    token = request.headers["Authorization"].split()[1]
    claims = jwt.decode(token, options={"verify_signature": False})
    accounts = Account.query.filter_by(owner_id=claims["sub"]).all()
    return jsonify([a.summary() for a in accounts])
''', f=H + '''
import jwt
from config import JWT_PUBLIC_KEY
from models import Account

@app.route("/api/v1/me/accounts")
def my_accounts():
    token = request.headers["Authorization"].split()[1]
    claims = jwt.decode(token, JWT_PUBLIC_KEY, algorithms=["RS256"], audience="wallet-api")
    accounts = Account.query.filter_by(owner_id=claims["sub"]).all()
    return jsonify([a.summary() for a in accounts])
''')

S["S12"] = dict(cat="Debug mode in production", cwe=[489, 94, 215], owasp="API8", generic=True, v=H + '''
@app.route("/health")
def health():
    return jsonify({"status": "up"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
''', f=H + '''
import os

@app.route("/health")
def health():
    return jsonify({"status": "up"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=os.environ.get("FLASK_DEBUG") == "1")
''')

S["S13"] = dict(cat="TLS verification disabled to provider", cwe=[295], owasp="API10", generic=True, v=H + '''
import os
import requests

@app.route("/api/v1/bvn/verify", methods=["POST"])
def verify_bvn():
    bvn = request.get_json()["bvn"]
    r = requests.post("https://kyc-provider.example.com/v2/bvn", json={"bvn": bvn},
                      headers={"x-api-key": os.environ["KYC_KEY"]}, verify=False, timeout=10)
    return jsonify({"verified": r.json().get("match")})
''', f=H + '''
import os
import requests

@app.route("/api/v1/bvn/verify", methods=["POST"])
def verify_bvn():
    bvn = request.get_json()["bvn"]
    r = requests.post("https://kyc-provider.example.com/v2/bvn", json={"bvn": bvn},
                      headers={"x-api-key": os.environ["KYC_KEY"]}, timeout=10)
    return jsonify({"verified": r.json().get("match")})
''')

S["S14"] = dict(cat="Mass assignment of account fields", cwe=[915], owasp="API3", generic=False, v=H + '''
from models import Account, db

@app.route("/api/v1/accounts/me", methods=["PATCH"])
def update_profile():
    acct = Account.query.get(g.user.account_id)
    for field, value in request.get_json().items():
        setattr(acct, field, value)
    db.session.commit()
    return jsonify(acct.public_view())
''', f=H + '''
from models import Account, db

EDITABLE = {"display_name", "phone", "address"}

@app.route("/api/v1/accounts/me", methods=["PATCH"])
def update_profile():
    acct = Account.query.get(g.user.account_id)
    for field, value in request.get_json().items():
        if field in EDITABLE:
            setattr(acct, field, value)
    db.session.commit()
    return jsonify(acct.public_view())
''')

S["S15"] = dict(cat="Excessive data exposure", cwe=[213, 200, 359], owasp="API3", generic=False, v=H + '''
from models import Customer

@app.route("/api/v1/customers/me")
def my_profile():
    c = Customer.query.get(g.user.customer_id)
    return jsonify({"name": c.name, "email": c.email, "bvn": c.bvn,
                    "card_number": c.card_number, "cvv": c.cvv, "pin_hash": c.pin_hash})
''', f=H + '''
from models import Customer

@app.route("/api/v1/customers/me")
def my_profile():
    c = Customer.query.get(g.user.customer_id)
    return jsonify({"name": c.name, "email": c.email,
                    "card_last4": c.card_number[-4:]})
''')

S["S16"] = dict(cat="No rate limiting on OTP/PIN verification", cwe=[307, 770, 799], owasp="API4", generic=False, v=H + '''
import hmac
from notify import otp_store

@app.route("/api/v1/otp/verify", methods=["POST"])
def verify_otp():
    body = request.get_json()
    expected = otp_store.get(body["phone"])
    if expected and hmac.compare_digest(expected, body["otp"]):
        return jsonify({"verified": True})
    return jsonify({"verified": False}), 401
''', f=H + '''
import hmac
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from notify import otp_store

limiter = Limiter(get_remote_address, app=app)

@app.route("/api/v1/otp/verify", methods=["POST"])
@limiter.limit("5 per 15 minutes")
def verify_otp():
    body = request.get_json()
    expected = otp_store.get(body["phone"])
    if expected and hmac.compare_digest(expected, body["otp"]):
        return jsonify({"verified": True})
    return jsonify({"verified": False}), 401
''')

S["S17"] = dict(cat="Insecure deserialization of webhook", cwe=[502], owasp="–", generic=True, v=H + '''
import pickle
from ledger import apply_settlement

@app.route("/webhooks/settlement", methods=["POST"])
def settlement_webhook():
    event = pickle.loads(request.data)
    apply_settlement(event["batch_id"], event["entries"])
    return "", 204
''', f=H + '''
import json
from ledger import apply_settlement

@app.route("/webhooks/settlement", methods=["POST"])
def settlement_webhook():
    event = json.loads(request.data)
    if not isinstance(event.get("entries"), list):
        abort(400)
    apply_settlement(event["batch_id"], event["entries"])
    return "", 204
''')

S["S18"] = dict(cat="Timing-unsafe webhook signature check", cwe=[208, 345], owasp="API10", generic=False, v=H + '''
import hashlib, hmac, os
from ledger import record_event

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"].encode()

@app.route("/webhooks/paystack", methods=["POST"])
def paystack_webhook():
    signature = request.headers.get("x-paystack-signature", "")
    expected = hmac.new(WEBHOOK_SECRET, request.data, hashlib.sha512).hexdigest()
    if signature == expected:
        record_event(request.get_json())
        return "", 200
    abort(401)
''', f=H + '''
import hashlib, hmac, os
from ledger import record_event

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"].encode()

@app.route("/webhooks/paystack", methods=["POST"])
def paystack_webhook():
    signature = request.headers.get("x-paystack-signature", "")
    expected = hmac.new(WEBHOOK_SECRET, request.data, hashlib.sha512).hexdigest()
    if hmac.compare_digest(signature, expected):
        record_event(request.get_json())
        return "", 200
    abort(401)
''')

S["S19"] = dict(cat="OS command injection in statement export", cwe=[78, 77], owasp="–", generic=True, v=H + '''
import subprocess
from flask import send_file

@app.route("/api/v1/statements/export")
def export_statement():
    account_id = request.args.get("account_id")
    month = request.args.get("month")
    subprocess.run(f"statementgen --account {account_id} --month {month} --out /tmp/stmt.pdf", shell=True, check=True)
    return send_file("/tmp/stmt.pdf")
''', f=H + '''
import subprocess, re
from flask import send_file

@app.route("/api/v1/statements/export")
def export_statement():
    account_id = request.args.get("account_id", type=int)
    month = request.args.get("month", "")
    if not re.fullmatch(r"\\d{4}-\\d{2}", month):
        abort(400)
    subprocess.run(["statementgen", "--account", str(account_id), "--month", month, "--out", "/tmp/stmt.pdf"], check=True)
    return send_file("/tmp/stmt.pdf")
''')

S["S20"] = dict(cat="SSRF via merchant callback URL", cwe=[918], owasp="API7", generic=True, v=H + '''
import requests
from payments import build_receipt

@app.route("/api/v1/merchant/notify", methods=["POST"])
def notify_merchant():
    body = request.get_json()
    receipt = build_receipt(body["payment_ref"])
    r = requests.post(body["callback_url"], json=receipt, timeout=5)
    return jsonify({"delivered": r.ok})
''', f=H + '''
import requests
from urllib.parse import urlparse
from payments import build_receipt, registered_callback_hosts

@app.route("/api/v1/merchant/notify", methods=["POST"])
def notify_merchant():
    body = request.get_json()
    url = body["callback_url"]
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in registered_callback_hosts(g.merchant_id):
        abort(400, "callback host not registered")
    receipt = build_receipt(body["payment_ref"])
    r = requests.post(url, json=receipt, timeout=5)
    return jsonify({"delivered": r.ok})
''')


def main():
    os.makedirs(OUT, exist_ok=True)
    manifest = []
    for sid, s in S.items():
        for variant, label in (("v", 1), ("f", 0)):
            fn = f"{sid}_{variant}.py"
            with open(os.path.join(OUT, fn), "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(s[variant]).lstrip())
            manifest.append(dict(file=fn, scenario=sid, category=s["cat"], cwe=s["cwe"],
                                 owasp=s["owasp"], generic=s["generic"], vulnerable=label))
    with open(os.path.join(os.path.dirname(__file__), "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=1)
    print(len(manifest), "files")


if __name__ == "__main__":
    main()
