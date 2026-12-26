"""4つのサービスで共通に使う部品（教材用・架空データ）。"""
import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
import urllib.error
import urllib.request

from fastapi import Header, HTTPException


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def demo_token(name: str) -> str:
    value = os.environ.get(name, "")
    if len(value) < 16:
        raise RuntimeError(f"{name} must be at least 16 characters")
    return value


def bearer(authorization: str | None = Header(default=None)) -> str:
    """Authorization ヘッダーから Bearer トークンを取り出す。無い・空なら 401。"""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme != "Bearer" or not token.strip():
        raise HTTPException(401, "authentication_required")
    return token.strip()


def same(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8"))


@contextlib.contextmanager
def transaction():
    """書き込みを1つずつ順番に行う。

    HTTPException は「断る」という正常な結果なので、そこまでの書き込みは残す。それ以外の例外では取り消す。
    """
    conn = sqlite3.connect(os.environ["DB_PATH"], timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except HTTPException:
            conn.execute("COMMIT")
            raise
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
    finally:
        conn.close()


def request(method: str, url: str, token: str | None = None, payload: dict | None = None):
    """ほかのサービスを呼び、(状態コード, JSON) を返す。届かなければ 503。トークンはヘッダーで送る。"""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except ValueError:
            return e.code, None
    except OSError:
        raise HTTPException(503, "upstream_unavailable") from None


def authorize(token: str, scope: str) -> dict:
    """認可サーバーに、このトークンで scope の操作をしてよいかを問い合わせる。"""
    status, body = request("POST", os.environ["AUTHZ_URL"] + "/introspect", demo_token("LAB_SERVICE_TOKEN"),
                           {"token": token, "scope": scope})
    if status != 200:
        raise HTTPException(503, "authorization_unavailable")
    if not body["active"]:
        raise HTTPException(401, "invalid_token")
    if not body["allowed"]:
        raise HTTPException(403, "insufficient_scope")
    return body
