from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from models import Account, db

@app.route("/api/v1/accounts/me", methods=["PATCH"])
def update_profile():
    acct = Account.query.get(g.user.account_id)
    for field, value in request.get_json().items():
        setattr(acct, field, value)
    db.session.commit()
    return jsonify(acct.public_view())
