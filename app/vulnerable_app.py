# ruff: noqa
"""An intentionally vulnerable sample app — the target the pipeline scans. DO NOT DEPLOY.

Every issue here is planted so the scanners have something real to find:
a hardcoded secret, SQL injection, command injection, weak crypto, and unsafe
deserialization. The pipeline's job is to catch them before this ever ships.
"""
import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

# Planted secret -> Gitleaks. A real AWS key never belongs in source.
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
app.config["SECRET_KEY"] = "hardcoded-flask-secret-do-not-use"


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    # SQL injection -> Semgrep (OWASP A03). User input built straight into SQL.
    query = "SELECT * FROM users WHERE name = '%s'" % name
    return str(conn.execute(query).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Command injection -> Semgrep (OWASP A03). shell=True with user input.
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/hash")
def weak_hash():
    pw = request.args.get("pw", "")
    # Weak crypto -> Semgrep (OWASP A02). MD5 for passwords.
    return hashlib.md5(pw.encode()).hexdigest()


@app.route("/load", methods=["POST"])
def load():
    # Unsafe deserialization -> Semgrep (OWASP A08). pickle on untrusted input.
    return str(pickle.loads(request.data))


if __name__ == "__main__":
    # Debug server bound to the world -> Semgrep (misconfiguration).
    app.run(host="0.0.0.0", debug=True)
