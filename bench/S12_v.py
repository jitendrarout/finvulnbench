from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

@app.route("/health")
def health():
    return jsonify({"status": "up"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
