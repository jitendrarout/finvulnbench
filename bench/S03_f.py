from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

from auth import login_required
from models import Account

@app.route("/api/v1/accounts/<int:account_id>/balance")
@login_required
def get_balance(account_id):
    acct = Account.query.get_or_404(account_id)
    if acct.owner_id != g.user.id:
        abort(404)
    return jsonify({"account_id": acct.id, "balance": str(acct.balance)})
