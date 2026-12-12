#!/usr/bin/env bash
# main（脆弱性のある構成）で、公表された2つの構造と教材用の観点を再現する。
# 1件でも期待どおりにならなければ終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20740}"
BASE_URL="http://127.0.0.1:${PORT}"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  # service 識別子だけを確かめる（solution に当てたとき、攻撃が防がれた所で落ちることを確かめるため）
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-link-revocation-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-link-revocation-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

python3 - "$BASE_URL" <<'PY'
import json
import secrets
import subprocess
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1]
MARK = secrets.token_hex(4)


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, path, token=None, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # 接続失敗を「拒否された」と数えない
        fail(f"request error {method} {path}: {e}")


def as_json(text, label):
    try:
        return json.loads(text)
    except ValueError:
        fail(f"{label}: response is not JSON: {text[:200]}")


def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_share", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        fail(f"psql failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    return p.stdout.strip()


log_count_before = psql("SELECT count(*) FROM access_logs")
if not log_count_before.isdigit():
    fail(f"unexpected access_logs count: {log_count_before!r}")

print("=== [1] Permission layer: a retired officer still reads the registry, including documents added after retirement ===")
if psql("SELECT role || ':' || status FROM members WHERE member_id = 2") != "former_officer:retired":
    fail("seed member 2 is expected to be a retired former officer")
st, body = call("GET", "/api/folders/10/documents", "tok_officer_former")
if st != 200:
    fail(f"retired officer list expected 200 on main, got {st}")
doc_ids = [d.get("doc_id") for d in as_json(body, "list").get("documents", [])]
if 1002 not in doc_ids:
    fail(f"retired officer list is expected to include doc 1002, got {doc_ids}")
if psql("SELECT (d.created_at > m.retired_at)::text FROM documents d, members m WHERE d.doc_id = 1002 AND m.member_id = 2") != "true":
    fail("doc 1002 is expected to be created after member 2 retired")
st, body = call("GET", "/api/documents/1002", "tok_officer_former")
if st != 200 or "鈴木 一郎" not in body or "090-0000-0013" not in body:
    fail(f"retired officer is expected to read doc 1002 on main, got {st}")
st, body = call("GET", "/api/documents/1001", "tok_member_helper")
if st != 200 or "山田 太郎" not in body:
    fail(f"one-off helper with a leftover direct grant is expected to read doc 1001 on main, got {st}")
st, _ = call("GET", "/api/folders/10/documents", "tok_member_general")
if st != 403:
    fail(f"general member without a grant is expected to get 403, got {st}")
print("REPRODUCED [1]: retired officer (member 2) listed and read doc 1002 added after retirement; leftover helper grant also works.")

print("=== [2] Share link layer: links stay usable after the work is completed / expired / revoked ===")
if psql("SELECT status FROM tasks WHERE task_id = 401") != "completed":
    fail("seed task 401 is expected to be completed")
st, body = call("GET", "/s/lnk-acct2025-closed")
if st != 200 or "山田 太郎" not in body or "090-0000-0011" not in body:
    fail(f"link for completed task 401 is expected to open on main, got {st}")
# 506 は期限内・未失効で、作業 401 が完了済みであることだけが拒否の理由になるリンク
if psql("SELECT (task_id = 401 AND revoked_at IS NULL AND expires_at > now())::text FROM share_links WHERE link_id = 506") != "true":
    fail("seed link 506 is expected to belong to completed task 401, unrevoked and within expiry")
st, body = call("GET", "/s/lnk-acct2025-unexpired")
if st != 200 or "山田 太郎" not in body:
    fail(f"unexpired link for completed task 401 is expected to open on main, got {st}")
for code, label in (("lnk-fee2026-expired", "expired"), ("lnk-fee2026-revoked", "revoked"), ("lnk-fee2026-noexpiry", "no-expiry")):
    st, body = call("GET", f"/s/{code}")
    if st != 200 or "鈴木 一郎" not in body:
        fail(f"{label} link is expected to open on main, got {st}")
st, body = call("POST", "/api/documents/1003/share-links", "tok_officer_active", {"task_id": 401})
if st != 201:
    fail(f"creating a link for completed task 401 without expiry is expected to succeed on main, got {st}")
created = as_json(body, "create link")
if created.get("expires_at") is not None:
    fail(f"link created without expiry is expected to have expires_at=null on main, got {created.get('expires_at')}")
st, body = call("GET", created["url"])
if st != 200 or "山田 太郎" not in body:
    fail(f"newly created no-expiry link is expected to open on main, got {st}")
print("REPRODUCED [2]: links for a completed task (with and without expiry), expired, revoked and no-expiry links all opened without login; new links default to no expiry.")

print("=== [3] Lifecycle layer: offboarding and task completion leave grants and links in place ===")
st, body = call("POST", "/api/admin/members", "tok_admin_ops", {"display_name": f"検証用幹事 {MARK}", "role": "officer"})
if st != 201:
    fail(f"onboard expected 201, got {st}")
newcomer = as_json(body, "onboard")
mid, bearer = newcomer["member_id"], newcomer["bearer"]
st, _ = call("GET", "/api/folders/10/documents", bearer)
if st != 200:
    fail(f"new officer is expected to read the registry before offboarding, got {st}")
st, body = call("POST", "/api/admin/tasks", "tok_admin_ops", {"title": f"検証用の事務作業 {MARK}"})
if st != 201:
    fail(f"create task expected 201, got {st}")
task_id = as_json(body, "task")["task_id"]
st, body = call("POST", "/api/documents/1004/share-links", bearer, {"task_id": task_id, "expires_in_hours": 24})
if st != 201:
    fail(f"new officer creating a link expected 201, got {st}")
link = as_json(body, "link")
st, _ = call("POST", f"/api/admin/members/{mid}/offboard", "tok_admin_ops")
if st != 200:
    fail(f"offboard expected 200, got {st}")
if psql(f"SELECT status FROM members WHERE member_id = {int(mid)}") != "retired":
    fail("offboarded member is expected to be retired")
if psql(f"SELECT count(*) FROM folder_grants WHERE member_id = {int(mid)}") != "1":
    fail("on main, the direct grant is expected to remain after offboarding")
st, body = call("GET", "/api/documents/1002", bearer)
if st != 200 or "鈴木 一郎" not in body:
    fail(f"offboarded officer is expected to still read doc 1002 on main, got {st}")
# 退任した人が退任前に作ったリンクも、退任処理では失効しない
if psql(f"SELECT count(*) FROM share_links WHERE created_by = {int(mid)} AND revoked_at IS NULL") != "1":
    fail("on main, the link created by the offboarded member is expected to remain unrevoked")
st, body = call("GET", link["url"])
if st != 200 or "鈴木 一郎" not in body:
    fail(f"link created by the offboarded member is expected to still open on main, got {st}")
st, _ = call("POST", f"/api/admin/tasks/{task_id}/complete", "tok_admin_ops")
if st != 200:
    fail(f"complete task expected 200, got {st}")
if psql(f"SELECT count(*) FROM share_links WHERE task_id = {int(task_id)} AND revoked_at IS NULL") != "1":
    fail("on main, the task link is expected to remain unrevoked after task completion")
st, body = call("GET", link["url"])
if st != 200 or "鈴木 一郎" not in body:
    fail(f"task link is expected to still open after completion on main, got {st}")
print(f"REPRODUCED [3]: offboarded member {mid} kept its direct grant, session and its own link; completed task {task_id} kept its link active.")

print("=== [4] Monitoring layer (added for teaching): no access is recorded ===")
log_count_after = psql("SELECT count(*) FROM access_logs")
if log_count_after != log_count_before:
    fail(f"expected no new access_logs rows on main (before={log_count_before}, after={log_count_after})")
print(f"REPRODUCED [4]: access_logs stayed at {log_count_after} rows; nobody can tell later who opened what.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
