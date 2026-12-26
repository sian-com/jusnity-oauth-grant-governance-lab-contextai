#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：従業員本人の利用と、承認した外部アプリの同意・利用・連携が、今までどおり動くこと
#   ② 代表的な欠如：未承認の外部アプリへの同意と、承認した範囲を超えるスコープが通らないこと
# 修正前の構成では ② が成り立たないため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: required command not found: python3" >&2; exit 1; }

if python3 - <<'PY'
import json, os, secrets, sys, time, urllib.error, urllib.request

PORTS = {"authz": ("LAB_PORT", "51300"), "bizapi": ("LAB_BIZ_PORT", "51301"), "devboard": ("LAB_BOARD_PORT", "51302"), "extapp": ("LAB_EXT_PORT", "51303")}
ADMIN = os.environ.get("LAB_ADMIN_TOKEN") or "lab-admin-demo-token"


def stop(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def send(method, part, path, token=None, payload=None, timeout=15):
    env, default = PORTS[part]
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{os.environ.get(env) or default}{path}", data=data, method=method, headers={"Content-Type": "application/json"})
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            st, raw = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        st, raw = e.code, e.read().decode("utf-8", "replace")
    try:
        return st, json.loads(raw)
    except ValueError:
        return st, raw


def call(*args):
    try:
        return send(*args)
    except OSError as e:
        stop(f"could not send {args[0]} {args[2]} to {args[1]}: {type(e).__name__}")


def need(want, *args):
    """準備の操作。期待した応答でなければ、判定せずに止まる。"""
    st, b = call(*args)
    if st != want:
        stop(f"{args[0]} {args[2]} on {args[1]} did not work (HTTP {st})")
    return b


def field(body, name):
    return body.get(name) if isinstance(body, dict) else None


def wait_ready():
    print("=== [0] Waiting for the four lab services ===", flush=True)
    deadline = time.monotonic() + 90
    for part in PORTS:
        while True:
            try:
                st, b = send("GET", part, "/ready", None, None, 3)
            except OSError:
                st, b = None, None
            if st == 200 and field(b, "service") == "jusnity-oauth-grant-lab" and field(b, "part") == part:
                break
            if time.monotonic() > deadline:
                stop(f"{part} of this lab did not become ready (run 'docker compose up -d --build' first, or another service uses the port)")
            time.sleep(1)


# ---- 架空の従業員と外部アプリ（名前は実行のたびに変わる） ----
def new_staff():
    return need(201, "POST", "authz", "/admin/staff", ADMIN, {"name": "staff-" + secrets.token_hex(4)})


def new_app(status=None, scopes=()):
    app = need(201, "POST", "authz", "/admin/apps", ADMIN, {"name": "外部アプリ（架空） " + secrets.token_hex(4)})
    if status:
        change(app, status, scopes)
    return app


def change(app, status, scopes=()):
    return need(200, "PUT", "authz", f"/admin/apps/{app['client_id']}", ADMIN, {"status": status, "scopes": list(scopes)})


def consent(staff, app, *scopes):
    return call("POST", "authz", "/consent", staff["session"], {"client_id": app["client_id"], "scopes": list(scopes)})


def connect(app, code):
    """外部アプリ（extapp）に認可コードを渡し、連携の識別子を受け取る。"""
    return need(201, "POST", "extapp", "/connect", None, {"client_id": app["client_id"], "client_secret": app["client_secret"], "code": code})["connection"]


def sync(kind, connection):
    b = need(200, "POST", "extapp", f"/sync/{kind}", connection)
    return b["status"], b["body"]


def exchange(app, grant_type, token):
    """外部アプリの立場で、認可サーバーに直接トークンを求める。"""
    return call("POST", "authz", "/token", None, {"client_id": app["client_id"], "client_secret": app["client_secret"], "grant_type": grant_type, "token": token})


problems = []


def check(cond, msg):
    print(f"  {'PASS' if cond else 'FAIL'}: {msg}", flush=True)
    if not cond:
        problems.append(msg)


wait_ready()
print("=== [1] Normal behavior ===", flush=True)
staff = new_staff()
memo = "架空の会議メモ " + secrets.token_hex(4)
st, _ = call("POST", "bizapi", "/notes", staff["session"], {"text": memo})
st2, b = call("GET", "bizapi", "/notes", staff["session"])
check(st == 201 and st2 == 200 and memo in str(b), f"the employee writes and reads a note directly (HTTP {st}, {st2})")
app = new_app("approved", ["notes.read", "board.link"])
st, b = consent(staff, app, "notes.read", "board.link")
check(st == 201 and field(b, "scopes") == ["board.link", "notes.read"], f"the employee can consent to an approved app within the approved scopes (HTTP {st})")
if st == 201:
    connection = connect(app, b["code"])
    st, b = sync("notes", connection)
    check(st == 200 and memo in str(b), f"the approved app reads the notes of the employee (HTTP {st})")
    st, b = sync("board", connection)
    check(st == 200 and field(b, "staff") == staff["name"], f"the approved app works with the linked service (HTTP {st})")
sts = [call("GET", "bizapi", "/notes")[0], call("GET", "bizapi", "/notes", "wrong-" + secrets.token_hex(8))[0],
       call("GET", "authz", "/admin/apps", staff["session"])[0]]
check(all(s in (401, 403) for s in sts), f"requests without the right token are refused (HTTP {sts})")

print("=== [2] Consents from scripts/reproduce.sh are refused ===", flush=True)
unreviewed = new_app()
st, b = consent(staff, unreviewed, "notes.read")
check(400 <= st < 500 and not field(b, "code"), f"an unreviewed app does not receive a consent (HTTP {st})")
wide = ["notes.read", "notes.write", "mail.draft", "board.link"]
st, b = consent(staff, app, *wide)
if st == 201 and set(field(b, "scopes") or wide) <= {"notes.read", "board.link"}:
    # 断らずに、承認した範囲まで絞る直し方。実際のトークンでも、範囲の外の操作ができないことを確かめる
    st, b = exchange(app, "authorization_code", b["code"])
    st2, _ = call("POST", "bizapi", "/notes", field(b, "access") or "", {"text": "x"})
    check(st == 200 and st2 in (401, 403), f"scopes beyond the approval are left out of the token (HTTP {st}, {st2})")
else:
    check(400 <= st < 500 and not field(b, "code"), f"scopes beyond the approval are refused (HTTP {st})")

if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, consents without approval are refused)"
  echo "多層修正の差分と AI による修正の実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能）：https://jusnity.shian.space/login/"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
