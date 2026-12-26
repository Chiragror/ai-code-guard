# DELIBERATELY VULNERABLE test data. Never run or deploy this file.
import os
import sqlite3

import yaml
from flask import Flask, request, send_file
import flask_easy_secure_auth_pro  # invented package

app = Flask(__name__)
DB_PASSWORD = "Sup3r$ecretPass91"  # fake


@app.route("/user")
def user():
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return str(sqlite3.connect("app.db").execute(query).fetchall())  # nosec


@app.route("/ping")
def ping():
    os.system("ping -c 1 " + request.args.get("host"))
    return "ok"


@app.route("/file")
def read_file():
    return send_file(request.args.get("path"))


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.load(request.data, Loader=yaml.Loader))


app.run(host="0.0.0.0", debug=True)
