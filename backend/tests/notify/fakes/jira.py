"""Jira Cloud (REST v3) and Data Center (REST v2) as one ASGI app, from documentation
read 2026-12-25:

- Cloud OpenAPI: developer.atlassian.com/cloud/jira/platform/swagger-v3.v3.json
  (myself, issue, comment, createmeta, ``search/jql`` with ``nextPageToken``; it
  says search is not read-after-write).
- Data Center 10.2 OpenAPI:
  developer.atlassian.com/server/jira/platform/jira_software_dc_10002_swagger.v3.json
  (same resources under /rest/api/2, ``search`` with ``startAt``; text is a string).
- developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis and
  confluence.atlassian.com/enterprise/using-personal-access-tokens-1026032365.html
  (Basic email:token; ``Authorization: Bearer <PAT>``).
- developer.atlassian.com/cloud/jira/platform/apis/document/structure (ADF).

- ``id`` is an alias of the issue key field and takes ``in`` (Data Center fields
  reference, confluence.atlassian.com "Advanced searching - fields reference").

Not in the published Data Center schema, so assumptions: an ``id in`` list naming
a deleted issue is refused (it may instead just leave it out; both are handled); the createmeta pages hold
their entries under ``values``; ``statusCategory.key`` is new, indeterminate or
done; a summary is at most 255 characters. Never run against a real Jira.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import parse_qs

_SEARCH = re.compile(r'project = "([A-Z0-9_]+)" AND labels = "([A-Za-z0-9_.:-]+)"')
_SYNC = re.compile(r"id in \(([0-9]+(?:, [0-9]+)*)\)")
Answer = tuple[int, Any, dict[str, str]]


class FakeJira:
    def __init__(self, flavour: str = "cloud", *, token: str = "made-up-token") -> None:
        self.flavour, self.token = flavour, token
        self.email = "bot@example.com"
        self.me = (
            {"accountId": "5b10a-bot"} if flavour == "cloud" else {"name": "fkx-bot", "key": "JIRAUSER1"}
        )
        self.projects: dict[str, dict[str, Any]] = {"SEC": self.project()}
        self.issues: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.fail: list[tuple[str, str, int, dict[str, str]]] = []  # one-shot: method, path part
        self.lose_create_response = False
        self.index_lag = 0  # searches a new issue stays invisible to
        self.page_size = 50

    @staticmethod
    def project(*, extra: list[dict[str, Any]] | None = None, labels: bool = True) -> dict[str, Any]:
        names = ["project", "issuetype", "summary", "description", *(["labels"] if labels else [])]
        fields = [{"fieldId": n, "name": n.title(), "required": n != "labels", "hasDefaultValue": False}
                  for n in names]  # fmt: skip
        return {"types": [{"id": "10001", "name": "Task"}], "fields": [*fields, *(extra or [])]}

    def add_issue(self, project: str, labels: list[str], creator: dict[str, str] | None = None) -> str:
        issue_id = str(10000 + len(self.issues))
        fields = {"project": {"key": project}, "labels": labels, "summary": "x",
                  "status": {"name": "To Do", "statusCategory": {"key": "new"}},
                  "resolution": None, "creator": creator or self.me}  # fmt: skip
        key = f"{project}-{len(self.issues) + 1}"
        self.issues[issue_id] = {"id": issue_id, "key": key, "fields": fields, "comments": [], "lag": 0}
        return issue_id

    def set_done(self) -> None:
        for issue in self.issues.values():
            issue["fields"]["status"] = {"name": "Done", "statusCategory": {"key": "done"}}
            issue["fields"]["resolution"] = {"name": "Won't Do"}

    def calls(self, method: str, part: str) -> list[dict[str, Any]]:
        return [r for r in self.requests if r["method"] == method and part in r["path"]]

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        body = b""
        while True:
            event = await receive()
            body += event.get("body", b"")
            if not event.get("more_body"):
                break
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        request = {"method": scope["method"], "path": scope["path"], "headers": headers,
                   "query": {k: v[0] for k, v in parse_qs(scope["query_string"].decode()).items()},
                   "body": json.loads(body) if body else None}  # fmt: skip
        self.requests.append(request)
        status, answer, extra = self._answer(request)
        sent = [(k.encode(), v.encode()) for k, v in extra.items()]
        await send({"type": "http.response.start", "status": status, "headers": sent})
        await send(
            {"type": "http.response.body", "body": b"" if answer is None else json.dumps(answer).encode()}
        )

    def _authorised(self, header: str) -> bool:
        if self.flavour == "cloud":
            return header == "Basic " + base64.b64encode(f"{self.email}:{self.token}".encode()).decode()
        return header == f"Bearer {self.token}"

    def _answer(self, request: dict[str, Any]) -> Answer:
        version = "3" if self.flavour == "cloud" else "2"
        marker = f"/rest/api/{version}/"
        if marker not in request["path"]:
            return 404, None, {}
        for planned in list(self.fail):
            method, part, status, extra = planned
            if method == request["method"] and part in request["path"]:
                self.fail.remove(planned)
                return status, {"errorMessages": ["planned"], "errors": {}}, extra
        if not self._authorised(request["headers"].get("authorization", "")):
            return 401, {"errorMessages": ["Client must be authenticated"], "errors": {}}, {}
        return self._route(request, request["path"].split(marker, 1)[1].split("/"))

    def _route(self, request: dict[str, Any], parts: list[str]) -> Answer:
        method = request["method"]
        search = ["search", "jql"] if self.flavour == "cloud" else ["search"]
        if method == "GET" and parts == ["myself"]:
            return 200, {**self.me, "active": True}, {}
        if method == "GET" and parts == search:
            return self._search(request["query"])
        if method == "GET" and parts[:2] == ["issue", "createmeta"]:
            return self._createmeta(parts[2:], request["query"])
        if method == "POST" and parts == ["issue"]:
            return self._create(request["body"])
        if parts[0] != "issue" or parts[1] not in self.issues:
            return 404, {"errorMessages": ["Issue does not exist or you do not have permission"]}, {}
        issue = self.issues[parts[1]]
        if method == "GET" and len(parts) == 2:
            return 200, {k: issue[k] for k in ("id", "key", "fields")}, {}
        if method == "POST" and parts[2:] == ["comment"]:
            if problem := self._bad_text(request["body"].get("body")):
                return 400, {"errorMessages": [problem]}, {}
            issue["comments"].append(request["body"]["body"])
            return 201, {"id": str(len(issue["comments"]))}, {}
        return 405, None, {}

    def _createmeta(self, parts: list[str], query: dict[str, str]) -> Answer:
        project = self.projects.get(parts[0])
        if project is None or parts[1] != "issuetypes":
            return 400, {"errorMessages": ["No project could be found"]}, {}
        entries = project["types"] if len(parts) == 2 else project["fields"]
        start = int(query.get("startAt", 0))
        page = entries[start : start + self.page_size]
        name = "values" if self.flavour == "datacenter" else ("issueTypes" if len(parts) == 2 else "fields")
        return 200, {name: page, "startAt": start, "maxResults": self.page_size, "total": len(entries)}, {}

    def _bad_text(self, value: Any) -> str | None:
        if self.flavour == "datacenter":
            return None if isinstance(value, str) else "Operation value must be a string"
        if not isinstance(value, dict) or value.get("type") != "doc" or value.get("version") != 1:
            return "Operation value must be an Atlassian Document"
        for paragraph in value["content"]:
            nodes = paragraph.get("content", [])
            if paragraph["type"] != "paragraph" or any(
                set(n) != {"type", "text"} or n["type"] != "text" or not n["text"] for n in nodes
            ):
                return "INVALID_INPUT"
        return None

    def _create(self, body: dict[str, Any]) -> Answer:
        fields = body["fields"]
        project = self.projects.get(fields.get("project", {}).get("key", ""))
        if project is None:
            return 400, {"errors": {"project": "project is required"}}, {}
        known = {f["fieldId"] for f in project["fields"]}
        missing = [f["fieldId"] for f in project["fields"] if f["required"] and f["fieldId"] not in fields]
        summary = fields.get("summary", "")
        if missing or set(fields) - known or "\n" in summary or not 0 < len(summary) <= 255:
            return 400, {"errors": dict.fromkeys(missing or ["summary"], "invalid")}, {}
        if problem := self._bad_text(fields.get("description")):
            return 400, {"errors": {"description": problem}}, {}
        issue_id = self.add_issue(fields["project"]["key"], fields.get("labels", []))
        issue = self.issues[issue_id]
        issue["fields"] |= {k: v for k, v in fields.items() if k not in ("project", "labels")}
        issue["lag"] = self.index_lag
        if self.lose_create_response:
            self.lose_create_response = False
            raise ConnectionResetError("the answer never arrived")
        return 201, {"id": issue_id, "key": issue["key"], "self": f"/rest/api/issue/{issue_id}"}, {}

    def _matching(self, jql: str) -> list[dict[str, Any]] | None:
        if found := _SYNC.fullmatch(jql):
            ids = found[1].split(", ")
            # The stricter guess: one unknown id refuses the whole query.
            return [self.issues[i] for i in ids] if all(i in self.issues for i in ids) else None
        if not (found := _SEARCH.fullmatch(jql)):
            return None
        hits = []
        for issue in self.issues.values():
            if issue["fields"]["project"]["key"] == found[1] and found[2] in issue["fields"]["labels"]:
                if issue["lag"]:
                    issue["lag"] -= 1
                else:
                    hits.append(issue)
        return hits

    def _search(self, query: dict[str, str]) -> Answer:
        hits = self._matching(query.get("jql", ""))
        if hits is None or "fields" not in query:
            return 400, {"errorMessages": ["The JQL query could not be parsed"]}, {}
        cloud = self.flavour == "cloud"
        start = int(query.get("nextPageToken" if cloud else "startAt", 0))
        wanted = query["fields"].split(",")
        page = [{"id": i["id"], "key": i["key"], "fields": {f: i["fields"].get(f) for f in wanted}}
                for i in hits[start : start + self.page_size]]  # fmt: skip
        end = start + len(page)
        if cloud:
            more = {} if end >= len(hits) else {"nextPageToken": str(end)}
            return 200, {"issues": page, "isLast": not more, **more}, {}
        return 200, {"issues": page, "startAt": start, "maxResults": self.page_size, "total": len(hits)}, {}
