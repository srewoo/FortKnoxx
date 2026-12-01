# Fixture for `semgrep --test` — every rule needs a hit (ruleid) and a miss (ok).
import hashlib
import logging
import os
import re
import tarfile

import jinja2
import jwt
import ldap
import lxml.etree
from flask import Flask, redirect, render_template_string, request
from werkzeug.datastructures import Headers
from werkzeug.utils import secure_filename

app = Flask(__name__)


def xxe():
    # ruleid: fortknoxx-py-xxe
    lxml.etree.fromstring(request.files["xml"].read())
    # ok: fortknoxx-py-xxe
    lxml.etree.fromstring("<a/>")


def ldapi():
    conn = ldap.initialize("ldap://127.0.0.1")
    user = request.args["user"]
    # ruleid: fortknoxx-py-ldap-injection
    conn.search_s("dc=x", ldap.SCOPE_SUBTREE, "(user=%s)" % user)
    # ok: fortknoxx-py-ldap-injection
    re.compile("a+").search(user)


def xpath(tree):
    value = request.args["xpath"]
    # ruleid: fortknoxx-py-xpath-injection
    tree.xpath("/tag[@id='%s']" % value)
    # ok: fortknoxx-py-xpath-injection
    tree.xpath("/tag[@id=$v]", v=value)


def log_injection():
    name = request.args.get("name")
    # ruleid: fortknoxx-py-log-injection
    app.logger.info("User name: " + name)
    # ok: fortknoxx-py-log-injection
    app.logger.info("User name: " + name.replace("\n", ""))


def redos():
    # ruleid: fortknoxx-py-redos
    re.search(request.args["pattern"], "text")
    # ok: fortknoxx-py-redos
    re.search(re.escape(request.args["pattern"]), "text")


def header_injection():
    headers = Headers()
    # ruleid: fortknoxx-py-header-injection
    headers.add("Content-Type", request.args["ct"])
    meta = {}
    # ok: fortknoxx-py-header-injection
    meta["key"] = request.args["ct"]


def open_redirect():
    # ruleid: fortknoxx-py-open-redirect
    return redirect(request.args.get("target", ""))


def safe_redirect():
    # ok: fortknoxx-py-open-redirect
    return redirect("/home")


def path_traversal():
    # ruleid: fortknoxx-py-path-traversal
    open(os.path.join("/srv/files", request.args["name"]))
    # ok: fortknoxx-py-path-traversal
    open(os.path.join("/srv/files", secure_filename(request.args["name"])))


def zip_slip(path):
    t = tarfile.open(path)
    # ruleid: fortknoxx-py-archive-path-traversal
    t.extractall("/tmp/out")
    # ok: fortknoxx-py-archive-path-traversal
    t.extractall("/tmp/out", filter="data")


def ssti():
    # ruleid: fortknoxx-py-ssti
    return render_template_string(request.args["tpl"])


def safe_template():
    # ok: fortknoxx-py-ssti
    return render_template_string("<p>{{ x }}</p>", x=request.args["x"])


def jinja_env():
    # ruleid: fortknoxx-py-jinja-autoescape-off
    env1 = jinja2.Environment(loader=jinja2.FileSystemLoader("."))
    # ok: fortknoxx-py-jinja-autoescape-off
    env2 = jinja2.Environment(loader=jinja2.FileSystemLoader("."), autoescape=True)
    return env1, env2


def jwt_check(token, key):
    # ruleid: fortknoxx-py-jwt-unverified
    jwt.decode(token, verify=False)
    # ok: fortknoxx-py-jwt-unverified
    jwt.decode(token, key, algorithms=["HS256"])


def stacktrace():
    import traceback

    try:
        pass
    except Exception:
        # ruleid: fortknoxx-py-stacktrace-exposure
        return traceback.format_exc()


def hashes(password, salt):
    # ruleid: fortknoxx-py-constant-salt
    hashlib.pbkdf2_hmac("sha256", password, b"static-salt", 100000)
    # ok: fortknoxx-py-constant-salt
    hashlib.pbkdf2_hmac("sha256", password, salt, 100000)
    # ruleid: fortknoxx-py-unsalted-password-hash
    hashlib.sha256(password.encode())
    # ok: fortknoxx-py-unsalted-password-hash
    hashlib.sha256(b"file contents")


def xxe_parser():
    # ruleid: fortknoxx-py-xxe-resolve-entities
    lxml.etree.XMLParser(resolve_entities=True)
    # ok: fortknoxx-py-xxe-resolve-entities
    lxml.etree.XMLParser(resolve_entities=False)


logging.getLogger(__name__)
