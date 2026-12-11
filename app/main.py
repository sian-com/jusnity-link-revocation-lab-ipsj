"""教材用の架空データ共有ストレージ（vulnerable main）。

公表された 2 つの構造（退任した幹事の閲覧権限が残る／作業後も共有リンクが有効なまま）を
ローカルで観察するための最小構成です。実在のサービスの実装を写したものではありません。
"""
import datetime
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-link-revocation-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
REGISTRY_FOLDER_ID = 10

app = FastAPI(title="demo shared storage lab", docs_url=None, redoc_url=None, openapi_url=None)


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def iso(value):
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return value


def current_member(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    bearer = authorization[len("Bearer "):].strip()
    row = conn.execute(
        "SELECT m.member_id, m.role, m.status FROM login_sessions s "
        "JOIN members m ON m.member_id = s.member_id WHERE s.session_id = %s",
        (bearer,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row


def require_admin(member: dict) -> None:
    if member["role"] != "admin" or member["status"] != "active":
        raise HTTPException(status_code=403, detail="forbidden")


def can_read_folder(conn: psycopg.Connection, member: dict, folder_id: int) -> bool:
    # 脆弱性（権限層）：個人アカウントへの直接付与（folder_grants）の有無だけで判定している。
    # 退任・異動（members.role / members.status）や、役割ごとの規則（folder_roles）を見ていない。
    row = conn.execute(
        "SELECT 1 FROM folder_grants WHERE folder_id = %s AND member_id = %s",
        (folder_id, member["member_id"]),
    ).fetchone()
    return row is not None


@app.get("/ready")
def ready():
    with db() as conn:
        n_docs = conn.execute("SELECT count(*) AS n FROM documents").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "documents_seeded": n_docs}


@app.get("/api/folders/{folder_id}/documents")
def list_documents(folder_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        member = current_member(conn, authorization)
        if not can_read_folder(conn, member, folder_id):
            raise HTTPException(status_code=403, detail="forbidden")
        rows = conn.execute(
            "SELECT doc_id, title, created_at FROM documents WHERE folder_id = %s ORDER BY doc_id",
            (folder_id,),
        ).fetchall()
    return {
        "folder_id": folder_id,
        "documents": [{"doc_id": r["doc_id"], "title": r["title"], "created_at": iso(r["created_at"])} for r in rows],
    }


@app.get("/api/documents/{doc_id}")
def read_document(doc_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        member = current_member(conn, authorization)
        doc = conn.execute(
            "SELECT doc_id, folder_id, title, body_text, created_at FROM documents WHERE doc_id = %s",
            (doc_id,),
        ).fetchone()
        if doc is None or not can_read_folder(conn, member, doc["folder_id"]):
            raise HTTPException(status_code=403, detail="forbidden")
    return {"document": {**doc, "created_at": iso(doc["created_at"])}}


class ShareLinkRequest(BaseModel):
    task_id: int
    expires_in_hours: Optional[int] = None


@app.post("/api/documents/{doc_id}/share-links", status_code=201)
def create_share_link(doc_id: int, body: ShareLinkRequest, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        member = current_member(conn, authorization)
        doc = conn.execute("SELECT folder_id FROM documents WHERE doc_id = %s", (doc_id,)).fetchone()
        if doc is None or not can_read_folder(conn, member, doc["folder_id"]):
            raise HTTPException(status_code=403, detail="forbidden")
        task = conn.execute("SELECT task_id FROM tasks WHERE task_id = %s", (body.task_id,)).fetchone()
        if task is None:
            raise HTTPException(status_code=404, detail="task_not_found")
        # 脆弱性（共有リンク層）：期限を指定しなければ無期限、上限もない。作業が完了済みかも見ない。
        expires_at = None
        if body.expires_in_hours is not None:
            expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=body.expires_in_hours)
        code = "lnk-" + secrets.token_urlsafe(18)
        row = conn.execute(
            "INSERT INTO share_links (link_code, doc_id, task_id, created_by, expires_at) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING link_id, expires_at",
            (code, doc_id, body.task_id, member["member_id"], expires_at),
        ).fetchone()
    return {"link_id": row["link_id"], "url": f"/s/{code}", "expires_at": iso(row["expires_at"])}


@app.get("/s/{link_code}")
def open_share_link(link_code: str):
    with db() as conn:
        # 脆弱性（共有リンク層）：リンクが存在すれば開ける。失効（revoked_at）・期限（expires_at）・
        # 作業の完了（tasks.status）をいずれも確かめていない。
        row = conn.execute(
            "SELECT d.title, d.body_text, t.title AS task_title FROM share_links l "
            "JOIN documents d ON d.doc_id = l.doc_id JOIN tasks t ON t.task_id = l.task_id "
            "WHERE l.link_code = %s",
            (link_code,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="link_not_available")
    return {"shared_document": {"title": row["title"], "body_text": row["body_text"], "task": row["task_title"]}}


class MemberRequest(BaseModel):
    display_name: str
    role: str = "officer"


@app.post("/api/admin/members", status_code=201)
def onboard_member(body: MemberRequest, authorization: Optional[str] = Header(default=None)):
    if body.role not in ("officer", "member"):
        raise HTTPException(status_code=422, detail="unsupported_role")
    with db() as conn:
        require_admin(current_member(conn, authorization))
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
    return {"member_id": m["member_id"], "bearer": bearer}


@app.post("/api/admin/members/{member_id}/offboard")
def offboard_member(member_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        require_admin(current_member(conn, authorization))
        # 脆弱性（運用層）：退任の処理は役割と状態の書き換えだけ。個人アカウントへの直接付与や
        # ログイン状態は残ったままになる（人事の手続きと権限の削除が連動していない）。
        row = conn.execute(
            "UPDATE members SET role = CASE WHEN role = 'officer' THEN 'former_officer' ELSE role END, "
            "status = 'retired', retired_at = now() WHERE member_id = %s AND role <> 'admin' RETURNING member_id",
            (member_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="member_not_found")
    return {"member_id": member_id, "status": "retired"}


class TaskRequest(BaseModel):
    title: str


@app.post("/api/admin/tasks", status_code=201)
def create_task(body: TaskRequest, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        require_admin(current_member(conn, authorization))
        row = conn.execute(
            "INSERT INTO tasks (title, status) VALUES (%s, 'open') RETURNING task_id", (body.title[:80],)
        ).fetchone()
    return {"task_id": row["task_id"], "status": "open"}


@app.post("/api/admin/tasks/{task_id}/complete")
def complete_task(task_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        require_admin(current_member(conn, authorization))
        # 脆弱性（運用層）：作業を完了にしても、その作業のために作った共有リンクは失効させない。
        row = conn.execute(
            "UPDATE tasks SET status = 'completed', completed_at = now() WHERE task_id = %s RETURNING task_id",
            (task_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="task_not_found")
    return {"task_id": task_id, "status": "completed"}
