#!/usr/bin/env bash
# 4つの観点の防御の欠如が、修正前の構成で実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 相手は、このラボの架空の4つのサービスだけ。トークンを盗む操作は無い。従業員が自分で同意し、外部アプリが
# 受け取った許可を使い、管理者がアプリを禁止する、という普通の操作だけで確かめる。続けて何度でも実行できる。
set -euo pipefail

cd "$(dirname "$0")/.."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: required command not found: python3" >&2; exit 1; }

python3 - <<'PY'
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


def expect(cond, msg):
    if not cond:
        print(f"NOT REPRODUCED: {msg}", file=sys.stderr)
        sys.exit(1)


wait_ready()
staff = new_staff()
memo = "架空の会議メモ " + secrets.token_hex(4)
need(201, "POST", "bizapi", "/notes", staff["session"], {"text": memo})

print("=== [1] Layer 1: consent does not look at the approval of the organization ===", flush=True)
app = new_app()
st, b = consent(staff, app, "notes.read")
expect(st == 201, f"an unreviewed app was refused at the consent (HTTP {st})")
st, b = sync("notes", connect(app, b["code"]))
expect(st == 200 and memo in str(b), f"the unreviewed app could not read the notes (HTTP {st})")
print("REPRODUCED: an app that nobody approved received a consent and read the notes of the employee")
app = new_app("approved", ["notes.read"])
wide = ["notes.read", "notes.write", "mail.draft", "board.link"]
st, b = consent(staff, app, *wide)
expect(st == 201 and field(b, "scopes") == sorted(wide), f"scopes beyond the approved range were refused or reduced (HTTP {st})")
print("REPRODUCED: an app approved only for notes.read received all four scopes")

print("=== [2] Layer 2: blocking an app does not stop the grants it already has ===", flush=True)
connection = connect(app, b["code"])
expect(sync("notes", connection)[0] == 200 and sync("board", connection)[0] == 200, "the app could not work before it was blocked")
st, b = consent(staff, app, "notes.read")
st, tokens = exchange(app, "authorization_code", field(b, "code"))
expect(st == 200, f"the app could not receive its tokens before it was blocked (HTTP {st})")
change(app, "blocked")
st, _ = consent(staff, app, "notes.read")
expect(st == 403, f"a blocked app should not receive a new consent (HTTP {st})")
st, b = sync("notes", connection)
expect(st == 200 and memo in str(b), f"the grant stopped with the app (HTTP {st})")
st, _ = exchange(app, "refresh_token", tokens["refresh"])
expect(st == 200, f"the blocked app could not renew its token (HTTP {st})")
print("REPRODUCED: the blocked app still reads the notes and renews its token")

print("=== [3] Layer 3: the linked service keeps its own token ===", flush=True)
st, b = sync("board", connection)
expect(st == 200 and field(b, "staff") == staff["name"], f"the token of the linked service stopped with the app (HTTP {st})")
print("REPRODUCED: the blocked app still reads the settings on the linked service with the token issued there")

print("=== [4] Layer 4: nothing connects the app, the employee and the scopes ===", flush=True)
events = [e["event"] for e in need(200, "GET", "authz", f"/admin/audit?client_id={app['client_id']}", ADMIN)["events"]]
expect(events == ["app_registered"], f"the audit log has more than the registration: {events}")
print("REPRODUCED: two consents, the API calls and the block left no audit record (only app_registered)")
print("ALL DEFENSE GAPS REPRODUCED")
PY
