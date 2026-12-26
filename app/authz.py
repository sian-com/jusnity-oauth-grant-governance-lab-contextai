"""
架空の会社の認可サーバー（教材用・脆弱な構成）。

- 従業員は、外部アプリに「自分の代わりに業務APIを使ってよい」という許可（grant）を与える。
- 管理者は、外部アプリの台帳（apps）で、状態（unreviewed / approved / blocked）と、承認する範囲（scopes）を決める。
- 業務API と連携先は、受け取ったトークンを /introspect で確かめる。

この構成には、教材用に次の欠陥を意図的に残している。
  層1. 同意のときに、管理者が承認したアプリか、承認した範囲のスコープかを確かめない。
  層2. 管理者がアプリを禁止しても、発行済みの許可とトークンが使える。
  層3. 許可を入口に連携先（devboard）が発行したトークンを、たどって止める仕組みが無い（devboard.py）。
  層4. 同意と、外部アプリによる利用が、監査記録（audit_log）に残らない。
"""
import json
import secrets
import time
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from common import bearer, demo_token, digest, same, transaction

SCOPES = ("notes.read", "notes.write", "mail.draft", "board.link")
CODE_TTL, ACCESS_TTL, REFRESH_TTL = 120, 900, 30 * 24 * 3600
ADMIN_TOKEN, SERVICE_TOKEN = demo_token("LAB_ADMIN_TOKEN"), demo_token("LAB_SERVICE_TOKEN")

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS staff (name TEXT PRIMARY KEY, session_hash TEXT NOT NULL UNIQUE)",
    """CREATE TABLE IF NOT EXISTS apps (
        client_id TEXT PRIMARY KEY, name TEXT NOT NULL, secret_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'unreviewed', scopes TEXT NOT NULL DEFAULT '[]')""",
    """CREATE TABLE IF NOT EXISTS grants (
        id INTEGER PRIMARY KEY AUTOINCREMENT, client_id TEXT NOT NULL, staff TEXT NOT NULL, scopes TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS tokens (
        token_hash TEXT PRIMARY KEY, grant_id INTEGER NOT NULL, kind TEXT NOT NULL, expires_at REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, event TEXT NOT NULL,
        staff TEXT, client_id TEXT, scopes TEXT NOT NULL, detail TEXT)""",
)
with transaction() as _conn:
    for _statement in SCHEMA:
        _conn.execute(_statement)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

Name = Annotated[str, Field(min_length=1, max_length=80)]
Secret = Annotated[str, Field(min_length=1, max_length=200)]
ScopeList = Annotated[list[Literal[SCOPES]], Field(max_length=len(SCOPES))]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NameIn(Body):
    name: Name


class AppChange(Body):
    status: Literal["unreviewed", "approved", "blocked"]
    scopes: ScopeList


class ConsentIn(Body):
    client_id: Name
    scopes: Annotated[ScopeList, Field(min_length=1)]


class TokenIn(Body):
    grant_type: Literal["authorization_code", "refresh_token"]
    client_id: Name
    client_secret: Secret
    token: Secret  # 認可コード、または更新トークン


class IntrospectIn(Body):
    token: Secret
    scope: Literal[SCOPES]


def require_admin(token: str = Depends(bearer)) -> None:
    if not same(token, ADMIN_TOKEN):
        raise HTTPException(401, "admin_required")


def require_service(token: str = Depends(bearer)) -> None:
    if not same(token, SERVICE_TOKEN):
        raise HTTPException(401, "service_required")


def require_staff(token: str = Depends(bearer)) -> str:
    """従業員本人のログインだけを受ける（外部アプリのトークンでは同意できない）。"""
    with transaction() as conn:
        row = conn.execute("SELECT name FROM staff WHERE session_hash = ?", (digest(token),)).fetchone()
    if not row:
        raise HTTPException(401, "login_required")
    return row["name"]


def issue(conn, grant_id: int, kind: str, ttl: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO tokens (token_hash, grant_id, kind, expires_at) VALUES (?, ?, ?, ?)",
                 (digest(token), grant_id, kind, time.time() + ttl))
    return token


def audit(conn, event: str, *, staff=None, client_id=None, scopes=(), detail=None) -> None:
    """監査記録に1行足す。トークン・秘密の値・業務データの中身は渡さない。"""
    conn.execute("INSERT INTO audit_log (at, event, staff, client_id, scopes, detail) VALUES (?, ?, ?, ?, ?, ?)",
                 (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), event, staff, client_id, json.dumps(sorted(scopes)), detail))


@app.get("/ready")
def ready():
    with transaction() as conn:
        conn.execute("SELECT count(*) FROM apps").fetchone()
    return {"service": "jusnity-oauth-grant-lab", "part": "authz"}


# ---- 従業員 ----
@app.post("/consent", status_code=201)
def consent(payload: ConsentIn, staff: str = Depends(require_staff)):
    scopes = sorted(set(payload.scopes))
    with transaction() as conn:
        target = conn.execute("SELECT status, scopes FROM apps WHERE client_id = ?", (payload.client_id,)).fetchone()
        if target is None:
            raise HTTPException(404, "unknown_app")
        # 欠陥（層1・教材用）：禁止済みのアプリだけを断り、未承認のアプリと、承認した範囲を超えるスコープを通している
        if target["status"] == "blocked":
            raise HTTPException(403, "app_blocked")
        grant_id = conn.execute("INSERT INTO grants (client_id, staff, scopes) VALUES (?, ?, ?)",
                                (payload.client_id, staff, json.dumps(scopes))).lastrowid
        code = issue(conn, grant_id, "code", CODE_TTL)
    return {"code": code, "scopes": scopes}


# ---- 外部アプリ ----
@app.post("/token")
def token(payload: TokenIn):
    kind = "code" if payload.grant_type == "authorization_code" else "refresh"
    with transaction() as conn:
        client = conn.execute("SELECT secret_hash FROM apps WHERE client_id = ?", (payload.client_id,)).fetchone()
        if client is None or not same(digest(payload.client_secret), client["secret_hash"]):
            raise HTTPException(401, "invalid_client")
        # 欠陥（層2・教材用）：アプリがその後に禁止されたかを見ずに、トークンを出し直している
        row = conn.execute(
            "SELECT g.id, g.scopes FROM tokens t JOIN grants g ON g.id = t.grant_id "
            "WHERE t.token_hash = ? AND t.kind = ? AND g.client_id = ? AND t.expires_at > ?",
            (digest(payload.token), kind, payload.client_id, time.time())).fetchone()
        if row is None:
            raise HTTPException(400, "invalid_grant")
        out = {"access": issue(conn, row["id"], "access", ACCESS_TTL), "expires_in": ACCESS_TTL, "scopes": json.loads(row["scopes"])}
        if kind == "code":  # 認可コードは1回だけ使える
            conn.execute("DELETE FROM tokens WHERE token_hash = ?", (digest(payload.token),))
            out["refresh"] = issue(conn, row["id"], "refresh", REFRESH_TTL)
    return out


# ---- 業務API・連携先（サービス間） ----
@app.post("/introspect", dependencies=[Depends(require_service)])
def introspect(payload: IntrospectIn):
    """token で scope の操作をしてよいかを答える。従業員本人のログインは、すべての操作ができる。"""
    with transaction() as conn:
        person = conn.execute("SELECT name FROM staff WHERE session_hash = ?", (digest(payload.token),)).fetchone()
        if person:
            return {"active": True, "allowed": True, "staff": person["name"], "client_id": None}
        # 欠陥（層2・教材用）：アプリの状態を見ずに、期限だけで有効と答えている
        # 欠陥（層4・教材用）：外部アプリによる利用を記録していない
        row = conn.execute(
            "SELECT g.client_id, g.staff, g.scopes FROM tokens t JOIN grants g ON g.id = t.grant_id "
            "WHERE t.token_hash = ? AND t.kind = 'access' AND t.expires_at > ?",
            (digest(payload.token), time.time())).fetchone()
        if row is None:
            return {"active": False, "allowed": False, "staff": None, "client_id": None}
        return {"active": True, "allowed": payload.scope in json.loads(row["scopes"]),
                "staff": row["staff"], "client_id": row["client_id"]}


# ---- 管理者 ----
@app.post("/admin/staff", status_code=201, dependencies=[Depends(require_admin)])
def add_staff(payload: NameIn):
    session = secrets.token_urlsafe(32)
    with transaction() as conn:
        if conn.execute("SELECT 1 FROM staff WHERE name = ?", (payload.name,)).fetchone():
            raise HTTPException(409, "already_exists")
        conn.execute("INSERT INTO staff (name, session_hash) VALUES (?, ?)", (payload.name, digest(session)))
    return {"name": payload.name, "session": session}


@app.post("/admin/apps", status_code=201, dependencies=[Depends(require_admin)])
def add_app(payload: NameIn):
    client_id, secret = "app-" + secrets.token_hex(6), secrets.token_urlsafe(32)
    with transaction() as conn:
        conn.execute("INSERT INTO apps (client_id, name, secret_hash) VALUES (?, ?, ?)", (client_id, payload.name, digest(secret)))
        audit(conn, "app_registered", client_id=client_id)
    return {"client_id": client_id, "client_secret": secret, "status": "unreviewed", "scopes": []}


@app.get("/admin/apps", dependencies=[Depends(require_admin)])
def list_apps():
    with transaction() as conn:
        rows = conn.execute("SELECT client_id, name, status, scopes FROM apps ORDER BY rowid").fetchall()
    return {"apps": [{**dict(r), "scopes": json.loads(r["scopes"])} for r in rows]}


@app.put("/admin/apps/{client_id}", dependencies=[Depends(require_admin)])
def change_app(client_id: str, payload: AppChange):
    scopes = sorted(set(payload.scopes))
    with transaction() as conn:
        # 欠陥（層2〜4・教材用）：台帳を書き換えるだけで、発行済みの許可・連携先のトークン・監査記録には何もしない
        changed = conn.execute("UPDATE apps SET status = ?, scopes = ? WHERE client_id = ?",
                               (payload.status, json.dumps(scopes), client_id)).rowcount
        if not changed:
            raise HTTPException(404, "unknown_app")
    return {"client_id": client_id, "status": payload.status, "scopes": scopes}


@app.get("/admin/audit", dependencies=[Depends(require_admin)])
def read_audit(client_id: str | None = None):
    """監査記録を古い順に返す（新しい方から最大1000行）。client_id を付けると、そのアプリの行だけを返す。"""
    with transaction() as conn:
        rows = conn.execute("SELECT * FROM audit_log WHERE ?1 IS NULL OR client_id = ?1 ORDER BY id DESC LIMIT 1000", (client_id,)).fetchall()
    return {"events": [{**dict(r), "scopes": json.loads(r["scopes"])} for r in reversed(rows)]}
