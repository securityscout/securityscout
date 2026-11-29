"""Engagement CRUD."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel

from api.app import ApiError
from triage import db
from triage import github_org

router = APIRouter()


class EngagementIn(BaseModel):
    name: str
    org: str
    policy_json: dict[str, Any] = {}


class EngagementImportIn(BaseModel):
    org: str


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _engagement(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "org": row["org"],
        "policy_json": json.loads(row["policy_json"]),
        "created_at": row["created_at"],
    }


# One statement for the whole list. "Last run" is the highest runs.rowid:
# API-created runs never set started_at and runs has no created_at, while
# runs are never deleted or replaced, so rowid is insertion order. The count
# is a correlated subquery because a LEFT JOIN ... GROUP BY with COUNT(*)
# counts run rows for engagements whose runs have no findings.
_LIST_SQL = """
SELECT e.*,
       lr.id         AS last_run_id,
       lr.status     AS last_run_status,
       lr.started_at AS last_run_started_at,
       (SELECT COUNT(*) FROM findings f JOIN runs r ON r.id = f.run_id
         WHERE r.engagement_id = e.id) AS finding_count
FROM engagements e
LEFT JOIN runs lr
  ON lr.rowid = (SELECT MAX(rowid) FROM runs WHERE engagement_id = e.id)
ORDER BY e.created_at
"""


def _engagement_item(row: Any) -> dict[str, Any]:
    last_run = None
    if row["last_run_id"] is not None:
        last_run = {
            "id": row["last_run_id"],
            "status": row["last_run_status"],
            "started_at": row["last_run_started_at"],
        }
    return {
        **_engagement(row),
        "last_run": last_run,
        "finding_count": row["finding_count"],
    }


@router.get("/engagements")
def list_engagements(request: Request) -> dict[str, list[dict[str, Any]]]:
    with db.session(request.app.state.db_path) as conn:
        rows = conn.execute(_LIST_SQL).fetchall()
    return {"engagements": [_engagement_item(r) for r in rows]}


@router.post("/engagements", status_code=201)
def create_engagement(body: EngagementIn, request: Request) -> dict[str, Any]:
    eng_id = uuid.uuid4().hex
    created_at = _now()
    policy = json.dumps(body.policy_json)
    with db.session(request.app.state.db_path) as conn:
        conn.execute(
            "INSERT INTO engagements (id, name, org, policy_json, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (eng_id, body.name, body.org, policy, created_at),
        )
        row = conn.execute("SELECT * FROM engagements WHERE id = ?", (eng_id,)).fetchone()
    return _engagement(row)


@router.get("/engagements/{engagement_id}")
def get_engagement(engagement_id: str, request: Request) -> dict[str, Any]:
    with db.session(request.app.state.db_path) as conn:
        row = conn.execute(
            "SELECT * FROM engagements WHERE id = ?", (engagement_id,)
        ).fetchone()
    if row is None:
        raise ApiError(404, "not_found", "engagement not found")
    return _engagement(row)


@router.post("/engagements/import", status_code=201)
def import_engagement(body: EngagementImportIn, request: Request) -> dict[str, Any]:
    org = body.org.strip()
    if not org:
        raise ApiError(400, "invalid_request", "org is required")

    gh = getattr(request.app.state, "gh", None)
    try:
        result = github_org.import_org(org, db_path=request.app.state.db_path, gh=gh)
    except RuntimeError as exc:
        raise ApiError(502, "upstream", str(exc)) from exc

    with db.session(request.app.state.db_path) as conn:
        row = conn.execute(
            "SELECT * FROM engagements WHERE id = ?", (result["engagement_id"],)
        ).fetchone()
    return {**_engagement(row), "repos": result["repos"]}
