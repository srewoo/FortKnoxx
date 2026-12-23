"""Create the two test users (and use the seeded admin) in each benchmark app.

Everything here is what a tester does by hand before a scan: sign up, log in,
own at least one object. No vulnerability is exercised.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
from collections.abc import Callable
from typing import Any

import httpx

Auth = dict[str, Any]
PASSWORD = "Fkx-Bench-1!"  # noqa: S105 - throwaway accounts in disposable containers


def _claims(token: str) -> dict[str, Any]:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def wait_ready(url: str, timeout_s: int = 240) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if httpx.get(url, timeout=5).status_code < 500:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise TimeoutError(f"{url} never became ready")


def juice_shop(base: str) -> dict[str, Auth]:
    def login(email: str, password: str) -> Auth:
        r = httpx.post(f"{base}/rest/user/login", json={"email": email, "password": password}, timeout=20)
        token = r.raise_for_status().json()["authentication"]["token"]
        return {"bearer_token": token, "user_id": _claims(token)["data"]["id"], "email": email}

    out = {}
    for name in ("primary", "secondary"):
        email = f"fkx-{name}-{secrets.token_hex(3)}@example.test"
        httpx.post(
            f"{base}/api/Users",
            timeout=20,
            json={
                "email": email,
                "password": PASSWORD,
                "passwordRepeat": PASSWORD,
                "securityQuestion": {"id": 1},
                "securityAnswer": "x",
            },
        ).raise_for_status()
        out[name] = login(email, PASSWORD)
    out["admin"] = login("admin@juice-sh.op", "admin123")
    return out


def nodegoat(base: str) -> dict[str, Auth]:
    def login(user: str, password: str) -> Auth:
        with httpx.Client(timeout=20) as c:
            c.get(f"{base}/login")
            r = c.post(f"{base}/login", data={"userName": user, "password": password})
            if r.status_code != 302:
                raise RuntimeError(f"nodegoat login failed for {user}: {r.status_code}")
            page = c.get(f"{base}/dashboard" if user != "admin" else f"{base}/benefits").text
            found = re.search(r"/allocations/(\w+)", page)
            return {"cookie": f"connect.sid={c.cookies['connect.sid']}", "user_id": found and found.group(1)}

    return {
        "primary": login("user1", "User1_123"),
        "secondary": login("user2", "User2_123"),
        "admin": login("admin", "Admin_123"),
    }


def vampi(base: str) -> dict[str, Auth]:
    httpx.get(f"{base}/createdb", timeout=20).raise_for_status()

    def login(user: str, password: str) -> Auth:
        r = httpx.post(f"{base}/users/v1/login", json={"username": user, "password": password}, timeout=20)
        return {"bearer_token": r.json()["auth_token"], "user_id": user}

    out = {}
    for name in ("primary", "secondary"):
        user = f"fkx{name}{secrets.token_hex(2)}"
        httpx.post(
            f"{base}/users/v1/register",
            timeout=20,
            json={"username": user, "password": PASSWORD, "email": f"{user}@example.test"},
        ).raise_for_status()
        out[name] = login(user, PASSWORD)
        httpx.post(
            f"{base}/books/v1",
            json={"book_title": f"{user}-book", "secret": f"{user}-secret"},
            headers={"Authorization": f"Bearer {out[name]['bearer_token']}"},
            timeout=20,
        ).raise_for_status()
    out["admin"] = login("admin", "pass1")
    return out


def _crapi_vehicle(base: str, mail: str, email: str, headers: dict[str, str]) -> None:
    for _ in range(30):
        items = httpx.get(f"{mail}/api/v2/search", params={"kind": "to", "query": email}, timeout=10).json()[
            "items"
        ]
        for m in items:
            # Some MailHog builds leave Content.Body empty and keep the message only in its raw form.
            raw = m["Content"]["Body"] or m["Raw"]["Data"].split("\r\n\r\n", 1)[-1]
            body = re.sub(r"=\r?\n", "", raw).replace("=3D", "=")
            text = re.sub(r"<[^>]+>", " ", body)
            vin, pin = re.search(r"VIN\W+([0-9A-Z]{17})", text), re.search(r"Pincode\W+(\d{4})", text, re.I)
            if vin and pin:
                httpx.post(
                    f"{base}/identity/api/v2/vehicle/add_vehicle",
                    headers=headers,
                    timeout=20,
                    json={"vin": vin.group(1), "pincode": pin.group(1)},
                ).raise_for_status()
                return
        time.sleep(1)
    raise RuntimeError("crAPI vehicle mail not found")


def crapi(base: str, mail: str = "http://mailhog:8025") -> dict[str, Auth]:
    def login(email: str, password: str) -> Auth:
        r = httpx.post(
            f"{base}/identity/api/auth/login", json={"email": email, "password": password}, timeout=20
        )
        token = r.raise_for_status().json()["token"]
        return {"bearer_token": token, "user_id": email, "email": email}

    out = {}
    for name in ("primary", "secondary"):
        email = f"fkx-{name}-{secrets.token_hex(3)}@example.com"
        httpx.post(
            f"{base}/identity/api/auth/signup",
            timeout=30,
            json={
                "name": f"Fkx {name}",
                "email": email,
                "password": PASSWORD,
                "number": "9" + str(secrets.randbelow(10**9)).zfill(9),
            },
        ).raise_for_status()
        out[name] = login(email, PASSWORD)
        headers = {"Authorization": f"Bearer {out[name]['bearer_token']}"}
        _crapi_vehicle(base, mail, email, headers)
        httpx.post(
            f"{base}/workshop/api/shop/orders",
            headers=headers,
            timeout=20,
            json={"product_id": 1, "quantity": 1},
        ).raise_for_status()
        httpx.post(
            f"{base}/community/api/v2/community/posts",
            headers=headers,
            timeout=20,
            json={"title": f"hello {name}", "content": "first post"},
        ).raise_for_status()
    out["admin"] = login("admin@example.com", "Admin!123")
    return out


APPS: dict[str, tuple[str, str, Callable[[str], dict[str, Auth]]]] = {
    # app -> (base URL inside the benchmark network, readiness path, setup)
    "juice_shop": ("http://fkx-juice:3000", "/rest/admin/application-version", juice_shop),
    "nodegoat": ("http://fkx-nodegoat:4000", "/login", nodegoat),
    "vampi": ("http://fkx-vampi:5000", "/", vampi),
    "crapi": ("http://crapi-web:80", "/community/home", crapi),
}
