#!/usr/bin/env bash
# solution（多層修正済み）の各層を別々に確かめる。どれか1層の修正を戻すと終了コード 1 で止まる。
# 判定は if と sys.exit(1) で行う（python の assert は使わない）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20740}"
BASE_URL="http://127.0.0.1:${PORT}"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-link-revocation-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-link-revocation-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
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
EXPECTED_LOGS = []
PII = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "090-0000-00", "@example.invalid", "東京都サンプル区")


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, path, token=None, body=None, log=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            result = (r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()})
    except urllib.error.HTTPError as e:
        result = (e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()})
    except Exception as e:  # 接続失敗・タイムアウトを「拒否された」と数えない
        fail(f"request error {method} {path}: {e}")
    if log is not None:
        EXPECTED_LOGS.append(log)
    return result


def as_json(text, label):
    try:
        return json.loads(text)
    except ValueError:
        fail(f"{label}: response is not JSON: {text[:200]}")


def expect_error(label, res, status, detail):
    st, body, _ = res
    if st != status:
        fail(f"{label}: expected HTTP {status}, got {st}")
    if as_json(body, label) != {"detail": detail}:
        fail(f"{label}: unexpected error body {body[:200]}")
    for marker in PII:
        if marker in body:
            fail(f"{label}: error body leaked '{marker}'")


def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_share", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        fail(f"psql failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    return p.stdout.strip()


def psql_expect(sql, want, label):
    got = psql(sql)
    if got != want:
        fail(f"{label}: expected {want!r}, got {got!r}")


start_log_id = psql("SELECT coalesce(max(log_id), 0) FROM access_logs")
if not start_log_id.isdigit():
    fail(f"unexpected max(log_id): {start_log_id!r}")

# ------------------------------------------------------------------ [1]
print("=== [1] Permission layer: role and status are checked at read time ===")
# 退任済みの幹事 B と単発の手伝い E の直接付与・ログイン状態は seed のまま残っている（＝拒否は閲覧時の判定による）
psql_expect("SELECT count(*) FROM folder_grants WHERE member_id = 2", "1", "seed grant of retired member 2 must still exist")
psql_expect("SELECT count(*) FROM login_sessions WHERE member_id = 2", "1", "seed session of retired member 2 must still exist")
psql_expect("SELECT count(*) FROM folder_grants WHERE member_id = 5", "1", "seed grant of helper member 5 must still exist")

expect_error("retired officer list", call("GET", "/api/folders/10/documents", "tok_officer_former",
             log=(2, "folder_list", "folder:10", "denied_forbidden")), 403, "forbidden")
expect_error("retired officer doc 1002", call("GET", "/api/documents/1002", "tok_officer_former",
             log=(2, "document_read", "doc:1002", "denied_forbidden")), 403, "forbidden")
expect_error("retired officer doc 1001", call("GET", "/api/documents/1001", "tok_officer_former",
             log=(2, "document_read", "doc:1001", "denied_forbidden")), 403, "forbidden")
expect_error("helper with leftover grant", call("GET", "/api/documents/1001", "tok_member_helper",
             log=(5, "document_read", "doc:1001", "denied_forbidden")), 403, "forbidden")
expect_error("general member list", call("GET", "/api/folders/10/documents", "tok_member_general",
             log=(4, "folder_list", "folder:10", "denied_forbidden")), 403, "forbidden")
expect_error("unauthenticated list", call("GET", "/api/folders/10/documents",
             log=(None, "folder_list", "folder:10", "denied_unauthenticated")), 401, "authentication_required")
expect_error("invalid bearer doc", call("GET", "/api/documents/1002", f"tok_invalid_{MARK}",
             log=(None, "document_read", "doc:1002", "denied_unauthenticated")), 401, "authentication_required")

st, body, hdr = call("GET", "/api/folders/10/documents", "tok_officer_active", log=(1, "folder_list", "folder:10", "allowed"))
if st != 200:
    fail(f"active officer list expected 200, got {st}")
ids = {d.get("doc_id") for d in as_json(body, "active list").get("documents", [])}
if not {1001, 1002, 1003, 1004} <= ids:
    fail(f"active officer list expected docs 1001-1004, got {sorted(ids)}")
if hdr.get("cache-control") != "no-store":
    fail("active officer list must have Cache-Control: no-store")
st, body, _ = call("GET", "/api/documents/1002", "tok_officer_active", log=(1, "document_read", "doc:1002", "allowed"))
if st != 200 or "鈴木 一郎" not in body:
    fail(f"active officer must read doc 1002, got {st}")
print("PASS [1]: retired officer and leftover helper grant denied (403) although their grants remain; active officer reads normally.")

# ------------------------------------------------------------------ [2]
print("=== [2] Share link layer: revoked / expired / no-expiry / closed-task links are refused ===")
psql_expect("SELECT (revoked_at IS NULL AND expires_at IS NULL)::text FROM share_links WHERE link_id = 501", "true",
            "seed link 501 must still be unrevoked and without expiry (refusal must come from the read-time check)")
# 506 は期限内・未失効。拒否の理由は「作業 401 が完了済み」だけになる（作業完了の判定を単独で確かめる）
psql_expect("SELECT (l.revoked_at IS NULL AND l.expires_at > now() AND t.status = 'completed')::text "
            "FROM share_links l JOIN tasks t ON t.task_id = l.task_id WHERE l.link_id = 506", "true",
            "seed link 506 must be unrevoked, within expiry and belong to the completed task 401")
for code, link_id, decision in (
    ("lnk-acct2025-closed", 501, "denied_task_closed"),
    ("lnk-acct2025-unexpired", 506, "denied_task_closed"),
    ("lnk-fee2026-expired", 503, "denied_expired"),
    ("lnk-fee2026-revoked", 504, "denied_revoked"),
    ("lnk-fee2026-noexpiry", 505, "denied_no_expiry"),
):
    res = call("GET", f"/s/{code}", log=(None, "share_link_open", f"link:{link_id}", decision))
    expect_error(f"link {link_id}", res, 404, "link_not_available")
expect_error("unknown link", call("GET", f"/s/lnk-unknown-{MARK}", log=(None, "share_link_open", "link:unknown", "denied_not_found")),
             404, "link_not_available")

st, body, hdr = call("GET", "/s/lnk-fee2026-open", log=(None, "share_link_open", "link:502", "allowed"))
if st != 200 or "鈴木 一郎" not in body:
    fail(f"valid link 502 must open, got {st}")
if hdr.get("cache-control") != "no-store" or hdr.get("referrer-policy") != "no-referrer":
    fail(f"valid link response must have no-store and no-referrer, got {hdr.get('cache-control')!r} {hdr.get('referrer-policy')!r}")

links_before = int(psql("SELECT count(*) FROM share_links"))
st, body, _ = call("POST", "/api/documents/1004/share-links", "tok_officer_active", {"task_id": 402})
if st != 201:
    fail(f"creating a link without expiry must succeed with the default expiry, got {st}")
created = as_json(body, "create link")
link_id = int(created["link_id"])
EXPECTED_LOGS.append((1, "share_link_create", f"link:{link_id}", "allowed"))
if not created.get("expires_at"):
    fail("created link must have expires_at")
psql_expect(f"SELECT (expires_at > now() + interval '71 hours' AND expires_at <= now() + interval '72 hours')::text "
            f"FROM share_links WHERE link_id = {link_id}", "true", "default expiry must be 72 hours")
st, body, _ = call("GET", created["url"], log=(None, "share_link_open", f"link:{link_id}", "allowed"))
if st != 200 or "鈴木 一郎" not in body:
    fail(f"newly created link must open, got {st}")
for hours in (100000, 169, 0, -1):
    expect_error(f"expires_in_hours={hours}", call("POST", "/api/documents/1004/share-links", "tok_officer_active",
                 {"task_id": 402, "expires_in_hours": hours}, log=(1, "share_link_create", "doc:1004", "denied_invalid_expiry")),
                 422, "expires_in_hours_out_of_range")
expect_error("link for completed task", call("POST", "/api/documents/1003/share-links", "tok_officer_active",
             {"task_id": 401, "expires_in_hours": 24}, log=(1, "share_link_create", "doc:1003", "denied_task_not_open")),
             409, "task_not_open")
expect_error("retired officer creates link", call("POST", "/api/documents/1004/share-links", "tok_officer_former",
             {"task_id": 402, "expires_in_hours": 24}, log=(2, "share_link_create", "doc:1004", "denied_forbidden")),
             403, "forbidden")
links_after = int(psql("SELECT count(*) FROM share_links"))
if links_after != links_before + 1:
    fail(f"only one link should have been created (before={links_before}, after={links_after})")
print("PASS [2]: closed-task (with and without expiry) / expired / revoked / no-expiry / unknown links refused with one 404 body; valid links open; expiry is mandatory (1-168h).")

# ------------------------------------------------------------------ [3]
print("=== [3] Lifecycle layer: offboarding revokes grants, sessions and the member's own links; task completion revokes task links ===")
st, body, _ = call("POST", "/api/admin/members", "tok_admin_ops", {"display_name": f"検証用幹事 {MARK}", "role": "officer"})
if st != 201:
    fail(f"onboard expected 201, got {st}")
newcomer = as_json(body, "onboard")
mid, bearer = int(newcomer["member_id"]), newcomer["bearer"]
EXPECTED_LOGS.append((9, "admin_onboard", f"member:{mid}", "allowed"))
st, _, _ = call("GET", "/api/folders/10/documents", bearer, log=(mid, "folder_list", "folder:10", "allowed"))
if st != 200:
    fail(f"new officer must read the registry before offboarding, got {st}")
psql_expect(f"SELECT count(*) FROM folder_grants WHERE member_id = {mid}", "1", "new officer grant before offboarding")
psql_expect(f"SELECT count(*) FROM login_sessions WHERE member_id = {mid}", "1", "new officer session before offboarding")


def new_task(label):
    st, body, _ = call("POST", "/api/admin/tasks", "tok_admin_ops", {"title": f"検証用の事務作業 {label} {MARK}"})
    if st != 201:
        fail(f"create task expected 201, got {st}")
    tid = int(as_json(body, "task")["task_id"])
    EXPECTED_LOGS.append((9, "admin_task_create", f"task:{tid}", "allowed"))
    return tid


def new_link(token, actor, tid):
    st, body, _ = call("POST", "/api/documents/1004/share-links", token, {"task_id": tid, "expires_in_hours": 24})
    if st != 201:
        fail(f"creating a link for task {tid} expected 201, got {st}")
    lk = as_json(body, "task link")
    lid = int(lk["link_id"])
    EXPECTED_LOGS.append((actor, "share_link_create", f"link:{lid}", "allowed"))
    st, _, _ = call("GET", lk["url"], log=(None, "share_link_open", f"link:{lid}", "allowed"))
    if st != 200:
        fail(f"link {lid} must open while its task is open, got {st}")
    return lid, lk["url"]


# 作業 A のリンクは退任する幹事が作る（退任処理での失効を確かめる）。作業 B のリンクは現任の幹事 A が作る（作業の完了処理での失効を確かめる）
task_a = new_task("A")
task_b = new_task("B")
own_link_id, own_link_url = new_link(bearer, mid, task_a)
task_link_id, task_link_url = new_link("tok_officer_active", 1, task_b)

expect_error("non-admin offboard", call("POST", f"/api/admin/members/{mid}/offboard", "tok_officer_active",
             log=(1, "admin_offboard", f"member:{mid}", "denied_forbidden")), 403, "forbidden")
expect_error("unauthenticated complete", call("POST", f"/api/admin/tasks/{task_b}/complete",
             log=(None, "admin_task_complete", f"task:{task_b}", "denied_unauthenticated")), 401, "authentication_required")

st, body, _ = call("POST", f"/api/admin/members/{mid}/offboard", "tok_admin_ops", log=(9, "admin_offboard", f"member:{mid}", "allowed"))
if st != 200:
    fail(f"offboard expected 200, got {st}")
psql_expect(f"SELECT status FROM members WHERE member_id = {mid}", "retired", "offboarded member status")
psql_expect(f"SELECT count(*) FROM folder_grants WHERE member_id = {mid}", "0", "direct grants must be removed by offboarding")
psql_expect(f"SELECT count(*) FROM login_sessions WHERE member_id = {mid}", "0", "sessions must be removed by offboarding")
psql_expect(f"SELECT count(*) || ':' || count(revoked_at) FROM share_links WHERE created_by = {mid}", "1:1",
            "links created by the offboarded member must be revoked by offboarding")
psql_expect(f"SELECT status FROM tasks WHERE task_id = {task_a}", "open", "task A must still be open (revocation must come from offboarding)")
expect_error("offboarded bearer", call("GET", "/api/folders/10/documents", bearer,
             log=(None, "folder_list", "folder:10", "denied_unauthenticated")), 401, "authentication_required")
expect_error("link created by offboarded member", call("GET", own_link_url,
             log=(None, "share_link_open", f"link:{own_link_id}", "denied_revoked")), 404, "link_not_available")
# 退任処理は他の人が作ったリンクまで失効させない
st, _, _ = call("GET", task_link_url, log=(None, "share_link_open", f"link:{task_link_id}", "allowed"))
if st != 200:
    fail(f"link created by the active officer must still open after someone else's offboarding, got {st}")
# 退任処理は他の人の直接付与・ログイン状態まで消さない（現任の幹事 A は読み続けられる）
psql_expect("SELECT count(*) FROM folder_grants WHERE member_id = 1", "1", "active officer grant must survive someone else's offboarding")
psql_expect("SELECT count(*) FROM login_sessions WHERE member_id = 1", "1", "active officer session must survive someone else's offboarding")
st, _, _ = call("GET", "/api/folders/10/documents", "tok_officer_active", log=(1, "folder_list", "folder:10", "allowed"))
if st != 200:
    fail(f"active officer list must still work after someone else's offboarding, got {st}")
st, body, _ = call("GET", "/api/documents/1002", "tok_officer_active", log=(1, "document_read", "doc:1002", "allowed"))
if st != 200 or "鈴木 一郎" not in body:
    fail(f"active officer must still read doc 1002 after someone else's offboarding, got {st}")

st, body, _ = call("POST", f"/api/admin/tasks/{task_b}/complete", "tok_admin_ops", log=(9, "admin_task_complete", f"task:{task_b}", "allowed"))
if st != 200:
    fail(f"complete task expected 200, got {st}")
psql_expect(f"SELECT count(*) || ':' || count(revoked_at) FROM share_links WHERE task_id = {task_b}", "1:1",
            "the task link must be revoked by task completion")
expect_error("task link after completion", call("GET", task_link_url,
             log=(None, "share_link_open", f"link:{task_link_id}", "denied_revoked")), 404, "link_not_available")
# 作業の完了処理は別の作業（402）のリンクまで失効させない
psql_expect("SELECT (revoked_at IS NULL)::text FROM share_links WHERE link_id = 502", "true",
            "link 502 of another task must not be revoked by completing task B")
st, body, _ = call("GET", "/s/lnk-fee2026-open", log=(None, "share_link_open", "link:502", "allowed"))
if st != 200 or "鈴木 一郎" not in body:
    fail(f"link 502 of another task must still open after completing task B, got {st}")
expect_error("offboard unknown member", call("POST", "/api/admin/members/999999/offboard", "tok_admin_ops",
             log=(9, "admin_offboard", "member:999999", "denied_not_found")), 404, "member_not_found")
print(f"PASS [3]: offboarding member {mid} removed its grant, session and own link; completing task {task_b} revoked its link; "
      "the active officer and the other task's link 502 were left intact; non-admins refused.")

# ------------------------------------------------------------------ [4]
print("=== [4] Monitoring layer (added for teaching): every request above is recorded 1-to-1 without PII or secrets ===")
raw = psql(
    "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_member_id, event_kind, target_ref, decision "
    f"FROM access_logs WHERE log_id > {int(start_log_id)}) t"
)
rows = as_json(raw or "[]", "access_logs")
actual = [(r["actor_member_id"], r["event_kind"], r["target_ref"], r["decision"]) for r in rows]
if actual != EXPECTED_LOGS:
    fail(f"access_logs mismatch\nexpected ({len(EXPECTED_LOGS)}): {EXPECTED_LOGS}\nactual   ({len(actual)}): {actual}")
for marker in PII + ("tok_", "lnk-", bearer, MARK):
    if marker in raw:
        fail(f"access_logs leaked '{marker}'")

probe = r'''
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    for name, sql in (("select", "SELECT * FROM access_logs LIMIT 1"),
                      ("update", "UPDATE access_logs SET decision = 'allowed'"),
                      ("delete", "DELETE FROM access_logs")):
        try:
            with conn.transaction():
                conn.execute(sql)
            out[name] = "succeeded"
        except psycopg.Error as e:
            out[name] = e.sqlstate
print(json.dumps(out))
'''
p = subprocess.run(["docker", "compose", "exec", "-T", "app", "python3", "-c", probe], capture_output=True, text=True, timeout=60)
if p.returncode != 0:
    fail(f"app DB probe failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
got = as_json(p.stdout.strip(), "db probe")
if got != {"is_super": False, "select": "42501", "update": "42501", "delete": "42501"}:
    fail(f"app DB role must not read/update/delete access_logs: {got}")
print(f"PASS [4]: {len(actual)} requests matched 1-to-1 in access_logs with no PII/bearer/link codes; app role cannot read, update or delete the log (42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
