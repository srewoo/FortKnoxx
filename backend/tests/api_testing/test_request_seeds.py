"""Requests for an attack tool, built from the inputs a handler reads."""

from __future__ import annotations

import json

from engines.api_testing.request_seeds import inputs_of, request_seeds
from scanners.zap.automation import build_automation_plan
from scanners.zap.config import ZapScanConfig

APP = """
const express = require('express')
const app = express()
app.get('/search', (req, res) => { res.json(db.find(req.query.q, req.query['page'])) })
app.post('/login', (req, res) => { res.json(check(req.body.email, req.body.password)) })
app.get('/health', (req, res) => res.send('ok'))
app.post('/account/delete', (req, res) => { remove(req.body.reason) })
"""


def test_should_read_input_names_in_both_styles():
    assert inputs_of("a = req.query.q; b = req.body['name']") == (["q"], ["name"])
    python = 'x = request.args.get("term"); y = request.json["title"]; z = request.form.get("note")'
    assert inputs_of(python) == (["term"], ["title", "note"])
    assert inputs_of("nothing here") == ([], [])


def test_should_build_one_request_per_route_that_reads_inputs(tmp_path):
    (tmp_path / "server.js").write_text(APP)
    seeds = request_seeds("http://app.test/", str(tmp_path), writes=True)
    assert {"url": "http://app.test/search?q=1&page=1", "method": "GET"} in seeds
    login = next(s for s in seeds if s["url"].endswith("/login"))
    assert login["method"] == "POST" and json.loads(login["data"]) == {"email": "1", "password": "1"}
    assert not [s for s in seeds if "health" in s["url"] or "delete" in s["url"]]  # no inputs; not safe


def test_should_send_no_bodies_unless_the_scan_may_write(tmp_path):
    (tmp_path / "server.js").write_text(APP)
    assert [s["method"] for s in request_seeds("http://app.test", str(tmp_path), writes=False)] == ["GET"]
    assert request_seeds("http://app.test", None, writes=True) == []
    assert request_seeds("http://app.test", str(tmp_path / "missing"), writes=True) == []


def test_should_hand_the_requests_to_zap():
    seed = {
        "url": "http://t/login",
        "method": "POST",
        "headers": ["Content-Type:application/json"],
        "data": "{}",
    }
    plan = build_automation_plan(
        ZapScanConfig(target_url="http://t", scan_type="full", seed_requests=[seed]), report_dir="/zap/wrk"
    )
    (job,) = (j for j in plan["jobs"] if j["type"] == "requestor")
    assert job["requests"] == [seed]


RISKY = """
const express = require('express')
const app = express()
app.put('/api/users/:id', (req, res) => { save(req.body.email, req.body.role) })
app.post('/api/users/:id/password', (req, res) => { set(req.body.newPassword) })
app.post('/api/withdraw', (req, res) => { move(req.body.amount, req.body.iban) })
app.post('/api/profile', (req, res) => { save(req.body.email) })
app.post('/api/notes', (req, res) => { add(req.body.text) })
app.post('/api/login', (req, res) => { check(req.body.email, req.body.password) })
"""


def test_should_send_bodies_only_where_nothing_existing_can_change(tmp_path):
    (tmp_path / "server.js").write_text(RISKY)
    sent = sorted(s["url"] for s in request_seeds("http://app.test", str(tmp_path), writes=True))
    assert sent == ["http://app.test/api/login", "http://app.test/api/notes"]
