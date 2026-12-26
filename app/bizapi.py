"""架空の業務API（教材用）。従業員本人か、従業員が許可した外部アプリが、メモとメールの下書きを扱う。"""
from typing import Annotated

from fastapi import Depends, FastAPI
from pydantic import BaseModel, ConfigDict, Field

from common import authorize, bearer, transaction

with transaction() as _conn:
    _conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, staff TEXT NOT NULL, text TEXT NOT NULL)")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class ItemIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: Annotated[str, Field(min_length=1, max_length=2000)]


def read(kind: str, staff: str) -> dict:
    with transaction() as conn:
        rows = conn.execute("SELECT id, text FROM items WHERE kind = ? AND staff = ? ORDER BY id", (kind, staff)).fetchall()
    return {"staff": staff, "items": [dict(r) for r in rows]}


def add(kind: str, staff: str, text: str) -> dict:
    with transaction() as conn:
        return {"id": conn.execute("INSERT INTO items (kind, staff, text) VALUES (?, ?, ?)", (kind, staff, text)).lastrowid}


@app.get("/ready")
def ready():
    return {"service": "jusnity-oauth-grant-lab", "part": "bizapi"}


@app.get("/notes")
def get_notes(token: str = Depends(bearer)):
    return read("note", authorize(token, "notes.read")["staff"])


@app.post("/notes", status_code=201)
def add_note(payload: ItemIn, token: str = Depends(bearer)):
    return add("note", authorize(token, "notes.write")["staff"], payload.text)


@app.get("/mail/drafts")
def get_drafts(token: str = Depends(bearer)):
    return read("draft", authorize(token, "mail.draft")["staff"])


@app.post("/mail/drafts", status_code=201)
def add_draft(payload: ItemIn, token: str = Depends(bearer)):
    return add("draft", authorize(token, "mail.draft")["staff"], payload.text)
