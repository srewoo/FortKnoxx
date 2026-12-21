import jwt
from jose import jwt as jose_jwt


def bad_pyjwt(token, key):
    # ruleid: fortknoxx-jwt-unpinned-alg-python
    return jwt.decode(token, key)


def bad_pyjwt_kwargs(token, key):
    # ruleid: fortknoxx-jwt-unpinned-alg-python
    return jwt.decode(token, key=key, audience="api")


def good_pyjwt(token, key):
    # ok: fortknoxx-jwt-unpinned-alg-python
    return jwt.decode(token, key, algorithms=["RS256"], audience="api")


def good_positional(token, key):
    # ok: fortknoxx-jwt-unpinned-alg-python
    return jwt.decode(token, key, ["HS256"])


def unverified_is_a_different_rule(token):
    # ok: fortknoxx-jwt-unpinned-alg-python
    return jwt.decode(token, "", options={"verify_signature": False})


def bad_python_jose(token, key):
    # ruleid: fortknoxx-jwt-unpinned-alg-python
    return jose_jwt.decode(token, key)
