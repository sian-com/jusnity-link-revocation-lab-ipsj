"""教材用の架空データ共有ストレージ（hardened solution）。

層1 権限：閲覧の時点で役割と状態を確かめる（直接付与が残っていても退任者・役割外は拒否）
層2 共有リンク：失効・期限・期限なし・作業完了をサーバー側で確かめ、作成時は期限を必須にする
層3 運用：退任処理で直接付与・ログイン状態・その人が作ったリンクを、作業の完了処理でその作業のリンクを同時に取り消す
層4 監視（教材用に足した関連対策）：許可と拒否を、個人情報・Bearer 値・リンクのコードを含めずに記録する
実在のサービスの実装を写したものではありません。
"""
import datetime
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-link-revocation-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
REGISTRY_FOLDER_ID = 10
LINK_DEFAULT_HOURS = 72
LINK_MAX_HOURS = 168

app = FastAPI(title="demo shared storage lab", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_store_headers(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/api/") or path.startswith("/s/"):
        response.headers["Cache-Control"] = "no-store"
    if path.startswith("/s/"):
        # リンクのコードが Referer で外部へ渡らないようにする
        response.headers["Referrer-Policy"] = "no-referrer"
    return response


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def iso(value):
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return value


# ---------------------------------------------------------------- 層4 監視
def audit(conn: psycopg.Connection, actor: Optional[int], event_kind: str, target_ref: str, decision: str) -> None:
    # 個人情報・Bearer 値・リンクのコードは記録しない（ID だけを記録する）
    conn.execute(
        "INSERT INTO access_logs (actor_member_id, event_kind, target_ref, decision) VALUES (%s, %s, %s, %s)",
        (actor, event_kind, target_ref, decision),
    )


def deny(conn, actor, event_kind, target_ref, decision, status_code, detail):
    audit(conn, actor, event_kind, target_ref, decision)
    raise HTTPException(status_code=status_code, detail=detail)


def current_member(conn: psycopg.Connection, authorization: Optional[str], event_kind: str, target_ref: str) -> dict:
    bearer = ""
    if authorization and authorization.startswith("Bearer "):
        bearer = authorization[len("Bearer "):].strip()
    row = None
    if bearer:
        row = conn.execute(
            "SELECT m.member_id, m.role, m.status FROM login_sessions s "
            "JOIN members m ON m.member_id = s.member_id WHERE s.session_id = %s",
            (bearer,),
        ).fetchone()
    if row is None:
        deny(conn, None, event_kind, target_ref, "denied_unauthenticated", 401, "authentication_required")
    return row


def require_admin(conn, member: dict, event_kind: str, target_ref: str) -> None:
    if member["role"] != "admin" or member["status"] != "active":
        deny(conn, member["member_id"], event_kind, target_ref, "denied_forbidden", 403, "forbidden")


# ---------------------------------------------------------------- 層1 権限
def can_read_folder(conn: psycopg.Connection, member: dict, folder_id: int) -> bool:
    # 直接付与が残っていても、閲覧する時点で「在任中」かつ「そのフォルダを読める役割」でなければ拒否する
    if member["status"] != "active":
        return False
    row = conn.execute(
        "SELECT 1 FROM folder_roles r JOIN folder_grants g ON g.folder_id = r.folder_id "
        "WHERE r.folder_id = %s AND r.role = %s AND g.member_id = %s",
        (folder_id, member["role"], member["member_id"]),
    ).fetchone()
    return row is not None


@app.get("/ready")
def ready():
    with db() as conn:
        n_docs = conn.execute("SELECT count(*) AS n FROM documents").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "documents_seeded": n_docs}


@app.get("/api/folders/{folder_id}/documents")
def list_documents(folder_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"folder:{folder_id}"
    with db() as conn:
        member = current_member(conn, authorization, "folder_list", target)
        if not can_read_folder(conn, member, folder_id):
            deny(conn, member["member_id"], "folder_list", target, "denied_forbidden", 403, "forbidden")
        rows = conn.execute(
            "SELECT doc_id, title, created_at FROM documents WHERE folder_id = %s ORDER BY doc_id",
            (folder_id,),
        ).fetchall()
        audit(conn, member["member_id"], "folder_list", target, "allowed")
    return {
        "folder_id": folder_id,
        "documents": [{"doc_id": r["doc_id"], "title": r["title"], "created_at": iso(r["created_at"])} for r in rows],
    }


@app.get("/api/documents/{doc_id}")
def read_document(doc_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"doc:{doc_id}"
    with db() as conn:
        member = current_member(conn, authorization, "document_read", target)
        doc = conn.execute(
            "SELECT doc_id, folder_id, title, body_text, created_at FROM documents WHERE doc_id = %s",
            (doc_id,),
        ).fetchone()
        if doc is None or not can_read_folder(conn, member, doc["folder_id"]):
            deny(conn, member["member_id"], "document_read", target, "denied_forbidden", 403, "forbidden")
        audit(conn, member["member_id"], "document_read", target, "allowed")
    return {"document": {**doc, "created_at": iso(doc["created_at"])}}


# ---------------------------------------------------------------- 層2 共有リンク
class ShareLinkRequest(BaseModel):
    task_id: int
    expires_in_hours: Optional[int] = None


@app.post("/api/documents/{doc_id}/share-links", status_code=201)
def create_share_link(doc_id: int, body: ShareLinkRequest, authorization: Optional[str] = Header(default=None)):
    target = f"doc:{doc_id}"
    with db() as conn:
        member = current_member(conn, authorization, "share_link_create", target)
        doc = conn.execute("SELECT folder_id FROM documents WHERE doc_id = %s", (doc_id,)).fetchone()
        if doc is None or not can_read_folder(conn, member, doc["folder_id"]):
            deny(conn, member["member_id"], "share_link_create", target, "denied_forbidden", 403, "forbidden")
        hours = LINK_DEFAULT_HOURS if body.expires_in_hours is None else body.expires_in_hours
        if hours < 1 or hours > LINK_MAX_HOURS:
            deny(conn, member["member_id"], "share_link_create", target, "denied_invalid_expiry", 422, "expires_in_hours_out_of_range")
        task = conn.execute("SELECT status FROM tasks WHERE task_id = %s", (body.task_id,)).fetchone()
        if task is None or task["status"] != "open":
            deny(conn, member["member_id"], "share_link_create", target, "denied_task_not_open", 409, "task_not_open")
        code = "lnk-" + secrets.token_urlsafe(18)
        with conn.transaction():
            row = conn.execute(
                "INSERT INTO share_links (link_code, doc_id, task_id, created_by, expires_at) "
                "VALUES (%s, %s, %s, %s, now() + make_interval(hours => %s)) RETURNING link_id, expires_at",
                (code, doc_id, body.task_id, member["member_id"], hours),
            ).fetchone()
            audit(conn, member["member_id"], "share_link_create", f"link:{row['link_id']}", "allowed")
    return {"link_id": row["link_id"], "url": f"/s/{code}", "expires_at": iso(row["expires_at"])}


@app.get("/s/{link_code}")
def open_share_link(link_code: str):
    with db() as conn:
        row = conn.execute(
            "SELECT l.link_id, l.revoked_at, l.expires_at, (l.expires_at IS NOT NULL AND l.expires_at > now()) AS within_expiry, "
            "t.status AS task_status, d.title, d.body_text, t.title AS task_title FROM share_links l "
            "JOIN documents d ON d.doc_id = l.doc_id JOIN tasks t ON t.task_id = l.task_id "
            "WHERE l.link_code = %s",
            (link_code,),
        ).fetchone()
        # どの理由で拒否しても応答は同じ（存在の有無や理由を外へ教えない）。理由は記録にだけ残す
        if row is None:
            deny(conn, None, "share_link_open", "link:unknown", "denied_not_found", 404, "link_not_available")
        target = f"link:{row['link_id']}"
        if row["revoked_at"] is not None:
            deny(conn, None, "share_link_open", target, "denied_revoked", 404, "link_not_available")
        if row["task_status"] != "open":
            deny(conn, None, "share_link_open", target, "denied_task_closed", 404, "link_not_available")
        if row["expires_at"] is None:
            deny(conn, None, "share_link_open", target, "denied_no_expiry", 404, "link_not_available")
        if not row["within_expiry"]:
            deny(conn, None, "share_link_open", target, "denied_expired", 404, "link_not_available")
        audit(conn, None, "share_link_open", target, "allowed")
    return {"shared_document": {"title": row["title"], "body_text": row["body_text"], "task": row["task_title"]}}


# ---------------------------------------------------------------- 層3 運用（手続きの連動）
class MemberRequest(BaseModel):
    display_name: str
    role: str = "officer"


@app.post("/api/admin/members", status_code=201)
def onboard_member(body: MemberRequest, authorization: Optional[str] = Header(default=None)):
    if body.role not in ("officer", "member"):
        raise HTTPException(status_code=422, detail="unsupported_role")
    with db() as conn:
        admin = current_member(conn, authorization, "admin_onboard", "member:new")
        require_admin(conn, admin, "admin_onboard", "member:new")
        login_name = "user_" + secrets.token_hex(6)
        with conn.transaction():
            m = conn.execute(
                "INSERT INTO members (login_name, display_name, role, status) VALUES (%s, %s, %s, 'active') RETURNING member_id",
                (login_name, body.display_name[:80], body.role),
            ).fetchone()
            bearer = "tok_" + secrets.token_urlsafe(18)
            conn.execute("INSERT INTO login_sessions (session_id, member_id) VALUES (%s, %s)", (bearer, m["member_id"]))
            if body.role == "officer":
                conn.execute(
                    "INSERT INTO folder_grants (folder_id, member_id, note) VALUES (%s, %s, '幹事就任時に付与')",
                    (REGISTRY_FOLDER_ID, m["member_id"]),
                )
            audit(conn, admin["member_id"], "admin_onboard", f"member:{m['member_id']}", "allowed")
    return {"member_id": m["member_id"], "bearer": bearer}


@app.post("/api/admin/members/{member_id}/offboard")
def offboard_member(member_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"member:{member_id}"
    with db() as conn:
        admin = current_member(conn, authorization, "admin_offboard", target)
        require_admin(conn, admin, "admin_offboard", target)
        # 退任の書き換えと、直接付与・ログイン状態・その人が作った共有リンクの取り消しを1つのトランザクションで行う
        with conn.transaction():
            row = conn.execute(
                "UPDATE members SET role = CASE WHEN role = 'officer' THEN 'former_officer' ELSE role END, "
                "status = 'retired', retired_at = now() WHERE member_id = %s AND role <> 'admin' RETURNING member_id",
                (member_id,),
            ).fetchone()
            grants = sessions = links = 0
            if row is not None:
                grants = conn.execute("DELETE FROM folder_grants WHERE member_id = %s", (member_id,)).rowcount
                sessions = conn.execute("DELETE FROM login_sessions WHERE member_id = %s", (member_id,)).rowcount
                # 退任した人が作ったリンクを、作業の完了や期限切れを待たずに失効させる
                links = conn.execute(
                    "UPDATE share_links SET revoked_at = now() WHERE created_by = %s AND revoked_at IS NULL", (member_id,)
                ).rowcount
                audit(conn, admin["member_id"], "admin_offboard", target, "allowed")
        if row is None:
            # 拒否の記録がロールバックで消えないよう、トランザクションの外で記録する
            deny(conn, admin["member_id"], "admin_offboard", target, "denied_not_found", 404, "member_not_found")
    return {"member_id": member_id, "status": "retired", "revoked_grants": grants, "revoked_sessions": sessions,
            "revoked_links": links}


class TaskRequest(BaseModel):
    title: str


@app.post("/api/admin/tasks", status_code=201)
def create_task(body: TaskRequest, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        admin = current_member(conn, authorization, "admin_task_create", "task:new")
        require_admin(conn, admin, "admin_task_create", "task:new")
        with conn.transaction():
            row = conn.execute(
                "INSERT INTO tasks (title, status) VALUES (%s, 'open') RETURNING task_id", (body.title[:80],)
            ).fetchone()
            audit(conn, admin["member_id"], "admin_task_create", f"task:{row['task_id']}", "allowed")
    return {"task_id": row["task_id"], "status": "open"}


@app.post("/api/admin/tasks/{task_id}/complete")
def complete_task(task_id: int, authorization: Optional[str] = Header(default=None)):
    target = f"task:{task_id}"
    with db() as conn:
        admin = current_member(conn, authorization, "admin_task_complete", target)
        require_admin(conn, admin, "admin_task_complete", target)
        # 作業の完了と、その作業のために作ったリンクの失効を1つのトランザクションで行う
        with conn.transaction():
            row = conn.execute(
                "UPDATE tasks SET status = 'completed', completed_at = now() WHERE task_id = %s RETURNING task_id",
                (task_id,),
            ).fetchone()
            revoked = 0
            if row is not None:
                revoked = conn.execute(
                    "UPDATE share_links SET revoked_at = now() WHERE task_id = %s AND revoked_at IS NULL", (task_id,)
                ).rowcount
                audit(conn, admin["member_id"], "admin_task_complete", target, "allowed")
        if row is None:
            deny(conn, admin["member_id"], "admin_task_complete", target, "denied_not_found", 404, "task_not_found")
    return {"task_id": task_id, "status": "completed", "revoked_links": revoked}
