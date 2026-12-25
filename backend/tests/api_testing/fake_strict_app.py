"""An API that validates what it is sent, for the request-builder tests.

A real FastAPI application, so the validator, the 422 layout and the OpenAPI
document are FastAPI's own and were not written to match the builder. Reach it
with ``client()``; nothing leaves the process.

Users: token ``tA`` is user ``1``, ``tB`` is user ``2``. Each entry of ``flaws``
switches one ownership check off: ``bola_read``, ``bola_put`` (project),
``bola_delete`` (project), ``bola_patch`` (task, a PATCH-only nested route).
"""

from __future__ import annotations

from itertools import count
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Response, UploadFile
from pydantic import BaseModel, ConfigDict, EmailStr, Field

BASE = "http://strict.test"
USERS = {"Bearer tA": "1", "Bearer tB": "2"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Settings(Strict):
    colour: Literal["red", "blue"]
    notify: bool = False


class Project(Strict):
    name: str = Field(min_length=3, max_length=40)
    visibility: Literal["private", "team"]
    settings: Settings
    contact: EmailStr
    seats: int = Field(default=1, ge=1, le=50)


class Task(Strict):
    title: str = Field(min_length=1, max_length=60)
    priority: int = Field(ge=1, le=5)
    note: str | None = Field(default=None, max_length=200)


class TaskPatch(Strict):
    title: str | None = Field(default=None, min_length=1, max_length=60)
    priority: int | None = Field(default=None, ge=1, le=5)
    note: str | None = Field(default=None, max_length=200)


class Book(Strict):
    book_title: str = Field(min_length=4)
    secret: str = Field(min_length=4)


class Ticket(Strict):
    subject: str
    urgent: bool


def _user(authorization: str = Header(default="", include_in_schema=False)) -> str:
    if authorization not in USERS:
        raise HTTPException(401, "not signed in")
    return USERS[authorization]


class StrictApp:
    def __init__(self, *flaws: str) -> None:
        self.flaws = set(flaws)
        self.rows: dict[str, dict[str, dict[str, Any]]] = {
            kind: {} for kind in ("projects", "tasks", "books", "contacts", "files", "tickets")
        }
        self._ids = count(1)
        self.app = FastAPI()
        self._projects()
        self._tasks()
        self._others()

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url=BASE)

    def _store(self, kind: str, user: str, data: dict[str, Any]) -> dict[str, Any]:
        row = {**data, "id": str(next(self._ids)), "ownerId": user}
        self.rows[kind][row["id"]] = row
        return row

    def _row(self, kind: str, rid: str, user: str, flaw: str) -> dict[str, Any]:
        row = self.rows[kind].get(rid)
        if row is None:
            raise HTTPException(404, "not found")
        if row["ownerId"] != user and flaw not in self.flaws:
            raise HTTPException(403, "denied")
        return row

    def _projects(self) -> None:
        app = self.app

        @app.post("/api/projects", status_code=201)
        def create(body: Project, user: str = Depends(_user)) -> dict[str, Any]:
            return {"data": self._store("projects", user, body.model_dump())}

        @app.get("/api/projects/{project_id}")
        def read(project_id: str, user: str = Depends(_user)) -> dict[str, Any]:
            return {"data": self._row("projects", project_id, user, "bola_read")}

        @app.put("/api/projects/{project_id}")
        def replace(project_id: str, body: Project, user: str = Depends(_user)) -> dict[str, Any]:
            row = self._row("projects", project_id, user, "bola_put")
            row.update(body.model_dump())
            return {"data": row}

        @app.delete("/api/projects/{project_id}", status_code=204)
        def delete(project_id: str, reason: str, user: str = Depends(_user)) -> Response:
            self._row("projects", project_id, user, "bola_delete")
            del self.rows["projects"][project_id]
            return Response(status_code=204)

    def _tasks(self) -> None:
        app = self.app

        @app.post("/api/projects/{project_id}/tasks", status_code=201)
        def create(project_id: str, body: Task, user: str = Depends(_user)) -> dict[str, Any]:
            self._row("projects", project_id, user, "none")
            return {"data": self._store("tasks", user, {**body.model_dump(), "project_id": project_id})}

        @app.get("/api/projects/{project_id}/tasks/{task_id}")
        def read(project_id: str, task_id: str, user: str = Depends(_user)) -> dict[str, Any]:
            return {"data": self._row("tasks", task_id, user, "bola_read")}

        @app.patch("/api/projects/{project_id}/tasks/{task_id}")
        def patch(
            project_id: str, task_id: str, body: TaskPatch, user: str = Depends(_user)
        ) -> dict[str, Any]:
            row = self._row("tasks", task_id, user, "bola_patch")
            row.update(body.model_dump(exclude_unset=True))
            return {"data": row}

        @app.delete("/api/projects/{project_id}/tasks/{task_id}", status_code=204)
        def delete(project_id: str, task_id: str, user: str = Depends(_user)) -> Response:
            self._row("tasks", task_id, user, "none")
            del self.rows["tasks"][task_id]
            return Response(status_code=204)

    def _others(self) -> None:
        app = self.app

        @app.post("/api/books", status_code=201)
        def add_book(body: Book, user: str = Depends(_user)) -> dict[str, Any]:
            if any(b["book_title"] == body.book_title for b in self.rows["books"].values()):
                raise HTTPException(409, "that title exists")
            self._store("books", user, body.model_dump())
            return {"book_title": body.book_title}  # addressed by its title, no id shown

        @app.get("/api/books/{book_title}")
        def book(book_title: str, user: str = Depends(_user)) -> dict[str, Any]:
            for row in self.rows["books"].values():
                if row["book_title"] == book_title:
                    return self._row("books", row["id"], user, "bola_read")
            raise HTTPException(404, "not found")

        @app.post("/api/contacts", status_code=201)
        def contact(
            full_name: str = Form(min_length=2), email: EmailStr = Form(), user: str = Depends(_user)
        ) -> dict[str, Any]:
            return {"data": self._store("contacts", user, {"full_name": full_name, "email": email})}

        @app.post("/api/files", status_code=201)
        def upload(
            attachment: UploadFile = File(), caption: str = Form(), user: str = Depends(_user)
        ) -> dict[str, Any]:
            size = len(attachment.file.read())
            return {"data": self._store("files", user, {"caption": caption, "size": size})}

        @app.post("/api/tickets", status_code=201)
        def ticket(body: Ticket, user: str = Depends(_user)) -> Response:
            row = self._store("tickets", user, body.model_dump())
            return Response(status_code=201, headers={"Location": f"/api/tickets/{row['id']}"})
