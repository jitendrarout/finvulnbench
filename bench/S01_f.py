from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import sqlite3

@app.route("/api/v1/transactions")
def list_transactions():
    account_id = request.args.get("account_id", type=int)
    conn = sqlite3.connect("ledger.db")
    cur = conn.cursor()
    cur.execute("SELECT id, amount, created_at FROM transactions WHERE account_id = ?", (account_id,))
    return jsonify(cur.fetchall())
