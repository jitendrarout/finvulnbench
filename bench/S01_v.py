from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import sqlite3

@app.route("/api/v1/transactions")
def list_transactions():
    account_id = request.args.get("account_id")
    conn = sqlite3.connect("ledger.db")
    cur = conn.cursor()
    query = "SELECT id, amount, created_at FROM transactions WHERE account_id = '%s'" % account_id
    cur.execute(query)
    return jsonify(cur.fetchall())
