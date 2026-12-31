from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import subprocess
from flask import send_file

@app.route("/api/v1/statements/export")
def export_statement():
    account_id = request.args.get("account_id")
    month = request.args.get("month")
    subprocess.run(f"statementgen --account {account_id} --month {month} --out /tmp/stmt.pdf", shell=True, check=True)
    return send_file("/tmp/stmt.pdf")
