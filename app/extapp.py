"""
社外の事業者が運営する外部アプリの代わり（教材用・架空）。会社の側からは直せない相手なので、修正の対象外。

利用者が同意して得た認可コードを受け取り、トークンを預かって、業務API と開発管理サービスを利用者の代わりに使う。
預かったトークンは応答に出さない。連携（connection）の識別子は推測できない乱数で、Authorization ヘッダーで受け取る。
"""
import os
import secrets

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from common import bearer, request

AUTHZ, BIZAPI, DEVBOARD = (os.environ[f"{n}_URL"] for n in ("AUTHZ", "BIZAPI", "DEVBOARD"))
CONNECTIONS: dict[str, dict] = {}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class ConnectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_id: str
    client_secret: str
    code: str


def connected(connection: str = Depends(bearer)) -> dict:
    if connection not in CONNECTIONS:
        raise HTTPException(401, "unknown_connection")
    return CONNECTIONS[connection]


def exchange(client: dict, grant_type: str, token: str):
    return request("POST", AUTHZ + "/token", None, {**client, "grant_type": grant_type, "token": token})


@app.get("/ready")
def ready():
    return {"service": "jusnity-oauth-grant-lab", "part": "extapp"}


@app.post("/connect", status_code=201)
def connect(payload: ConnectIn):
    client = {"client_id": payload.client_id, "client_secret": payload.client_secret}
    status, body = exchange(client, "authorization_code", payload.code)
    if status != 200:
        raise HTTPException(status, "could_not_connect")
    connection = secrets.token_urlsafe(24)
    CONNECTIONS[connection] = {"client": client, "access": body["access"], "refresh": body["refresh"], "link": None}
    return {"connection": connection, "scopes": body["scopes"]}


@app.post("/sync/notes")
def sync_notes(c: dict = Depends(connected)):
    """利用者のメモを読む。アクセストークンが使えなければ、更新トークンで取り直してもう一度だけ試す。"""
    status, body = request("GET", BIZAPI + "/notes", c["access"])
    if status == 401:
        renewed, fresh = exchange(c["client"], "refresh_token", c["refresh"])
        if renewed == 200:
            c["access"] = fresh["access"]
            status, body = request("GET", BIZAPI + "/notes", c["access"])
    return {"status": status, "body": body}


@app.post("/sync/board")
def sync_board(c: dict = Depends(connected)):
    """開発管理サービスにつなぎ（初回だけ）、連携トークンで設定を読む。"""
    if c["link"] is None:
        status, body = request("POST", DEVBOARD + "/link", c["access"])
        if status != 201:
            return {"status": status, "body": body}
        c["link"] = body["link"]
    status, body = request("GET", DEVBOARD + "/settings", c["link"])
    return {"status": status, "body": body}
