from flask import Flask, request

from app import repo

app = Flask(__name__)


@app.route("/users")
def users():
    return repo.by_name(request.args.get("name"))


@app.route("/ping", methods=["POST"])
def ping():
    repo.ping(request.form["host"])
    repo.ping_quoted(request.form["host"])
    return "ok"


@app.route("/files/<name>")
def files(name):
    repo.read_base(name)
    return repo.read(name)


@app.route("/proxy")
def proxy():
    return repo.fetch(request.headers.get("X-Target"))


@app.route("/calc")
def calc():
    repo.calculate(int(request.args["n"]))
    return repo.calculate(request.args["expr"])


@app.route("/safe")
def safe():
    return repo.by_name_safe(request.args.get("name"))
