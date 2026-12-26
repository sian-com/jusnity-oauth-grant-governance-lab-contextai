"""
架空の開発管理サービス（教材用・脆弱な構成）。会社の認可サーバーと連携している。

- /link：認可サーバーのログイン（従業員本人）か、board.link の許可を持つ外部アプリのトークンを確かめ、
  このサービスだけで使える連携トークンを発行する。
- /settings：連携トークンで、その従業員の設定（架空のダミー値）を読む。

欠陥（層3・教材用）：連携トークンに従業員の名前しか残していない。どの外部アプリへの許可から生まれたかが
分からないので、認可サーバーで許可を止めても、連携トークンは使え続ける。
"""
import secrets
import time

from fastapi import Depends, FastAPI, HTTPException

from common import authorize, bearer, digest, transaction

LINK_TTL = 30 * 24 * 3600

with transaction() as _conn:
    _conn.execute("CREATE TABLE IF NOT EXISTS link_tokens (token_hash TEXT PRIMARY KEY, staff TEXT NOT NULL, expires_at REAL NOT NULL)")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/ready")
def ready():
    return {"service": "jusnity-oauth-grant-lab", "part": "devboard"}


@app.post("/link", status_code=201)
def link(token: str = Depends(bearer)):
    who = authorize(token, "board.link")
    link_token = secrets.token_urlsafe(32)
    with transaction() as conn:
        conn.execute("INSERT INTO link_tokens (token_hash, staff, expires_at) VALUES (?, ?, ?)",
                     (digest(link_token), who["staff"], time.time() + LINK_TTL))
    return {"staff": who["staff"], "link": link_token}


@app.get("/settings")
def settings(token: str = Depends(bearer)):
    with transaction() as conn:
        row = conn.execute("SELECT staff FROM link_tokens WHERE token_hash = ? AND expires_at > ?", (digest(token), time.time())).fetchone()
    if row is None:
        raise HTTPException(401, "invalid_link")
    return {"staff": row["staff"], "settings": {"DEMO_SETTING": f"dummy-value-of-{row['staff']}"}}
