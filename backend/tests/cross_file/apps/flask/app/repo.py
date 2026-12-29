import os
import shlex
import sqlite3
import subprocess

import requests


def by_name(name):
    cursor = sqlite3.connect("db").cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")  # VULN:CWE-89
    return cursor.fetchone()


def by_name_safe(name):
    cursor = sqlite3.connect("db").cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cursor.fetchone()


def ping(host):
    subprocess.run("ping -c 1 " + host, shell=True)  # VULN:CWE-78


def ping_quoted(host):
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)


def read(name):
    return open("/srv/files/" + name).read()  # VULN:CWE-22


def read_base(name):
    return open(os.path.join("/srv/files", os.path.basename(name))).read()


def fetch(url):
    return requests.get(url).text  # VULN:CWE-918


def calculate(expression):
    return eval(expression)  # VULN:CWE-94
