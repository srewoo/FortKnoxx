from flask import request

from pkg.data import by_name


def handler(cursor):
    by_name(request.args["name"], cursor)
