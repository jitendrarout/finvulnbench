from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

import subprocess, re
from flask import send_file

@app.route("/api/v1/statements/export")
def export_statement():
    account_id = request.args.get("account_id", type=int)
    month = request.args.get("month", "")
    if not re.fullmatch(r"\d{4}-\d{2}", month):
        abort(400)
    subprocess.run(["statementgen", "--account", str(account_id), "--month", month, "--out", "/tmp/stmt.pdf"], check=True)
    return send_file("/tmp/stmt.pdf")
