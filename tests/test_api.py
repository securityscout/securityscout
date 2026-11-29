"""Control-plane HTTP: engagement, run, findings list, replay enqueue."""

from __future__ import annotations

import getpass
import os
import subprocess
import sys
from pathlib import Path

import pytest

from triage import db
from triage.config import REPO_ROOT


@pytest.fixture(autouse=True)
def _loopback_no_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pytest must never need an exported token or a bound address."""
    monkeypatch.delenv("TRIAGE_API_TOKEN", raising=False)
    monkeypatch.delenv("TRIAGE_API_HOST", raising=False)
    monkeypatch.delenv("TRIAGE_API_PORT", raising=False)


def _client(db_path: Path):
    from fastapi.testclient import TestClient

    from api.app import create_app

    db.init_schema(db_path)
    return TestClient(create_app(db_path))


def _seed_finding(db_path: Path, finding_id: str, status: str) -> None:
    with db.session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO findings (
              id, repo_url, sha, rule_id, file, line, status, source_kind
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'sast_csv')
            """,
            (
                finding_id,
                "https://github.com/acme/app.git",
                "deadbeefcafebabedeadbeefcafebabe",
                "rule.x",
                "src/a.py",
                1,
                status,
            ),
        )


def _seed_run(
    db_path: Path,
    run_id: str,
    status: str = "queued",
    policy_json: str = "{}",
) -> None:
    with db.session(db_path) as conn:
        conn.execute(
            "INSERT INTO engagements (id, name, org, policy_json, created_at) "
            "VALUES ('e1', 'acme-web', 'acme', ?, '2026-09-08T00:00:00+00:00')",
            (policy_json,),
        )
        conn.execute(
            """
            INSERT INTO runs (
              id, engagement_id, mode, playbook, repo, sha, status, budget_spent_usd
            ) VALUES (?, 'e1', 'triage', 'web-app.v1', 'acme/app', 'deadbeef', ?, 0)
            """,
            (run_id, status),
        )


def _status_of(db_path: Path, finding_id: str) -> str:
    with db.session(db_path) as conn:
        row = conn.execute(
            "SELECT status FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
    return row["status"]


def test_create_engagement_create_run_list_findings_replay_202(
    tmp_path: Path,
) -> None:
    from fastapi.testclient import TestClient

    from api.app import create_app

    db_path = tmp_path / "api.db"
    db.init_schema(db_path)
    client = TestClient(create_app(db_path))

    created = client.post(
        "/engagements",
        json={"name": "acme-web", "org": "acme", "policy_json": {}},
    )
    assert created.status_code == 201
    engagement = created.json()
    assert engagement["name"] == "acme-web"
    assert engagement["org"] == "acme"
    eng_id = engagement["id"]

    run_resp = client.post(
        f"/engagements/{eng_id}/runs",
        json={
            "mode": "triage",
            "playbook": "web-app.v1",
            "repo": "acme/app",
            "sha": "deadbeefcafebabedeadbeefcafebabe",
        },
    )
    assert run_resp.status_code == 201
    run = run_resp.json()
    assert run["engagement_id"] == eng_id
    assert run["mode"] == "triage"
    assert run["status"] == "queued"
    run_id = run["id"]

    with db.session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO findings (
              id, repo_url, sha, rule_id, file, line, status, run_id, source_kind
            ) VALUES (?, ?, ?, ?, ?, ?, 'done', ?, 'sast_csv')
            """,
            (
                "f1",
                "https://github.com/acme/app.git",
                "deadbeefcafebabedeadbeefcafebabe",
                "rule.x",
                "src/a.py",
                1,
                run_id,
            ),
        )

    listed = client.get("/findings", params={"engagement_id": eng_id})
    assert listed.status_code == 200
    findings = listed.json()["findings"]
    assert len(findings) == 1
    assert findings[0]["id"] == "f1"
    assert findings[0]["run_id"] == run_id

    replay = client.post("/findings/f1/replay")
    assert replay.status_code == 202
    body = replay.json()
    assert body["finding_id"] == "f1"
    assert body["replay_status"] == "queued"
    assert "passed" not in body


def test_token_set_requires_bearer_on_routers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRIAGE_API_TOKEN", "s3cret")
    client = _client(tmp_path / "api.db")
    payload = {"name": "acme-web", "org": "acme", "policy_json": {}}

    unauthenticated = client.post("/engagements", json=payload)
    assert unauthenticated.status_code == 401
    assert unauthenticated.json() == {
        "error": "unauthorized",
        "detail": "invalid or missing token",
    }
    assert unauthenticated.headers["www-authenticate"] == "Bearer"

    wrong = client.post(
        "/engagements", json=payload, headers={"Authorization": "Bearer nope"}
    )
    assert wrong.status_code == 401
    assert wrong.json()["error"] == "unauthorized"
    assert wrong.headers["www-authenticate"] == "Bearer"

    good = client.post(
        "/engagements", json=payload, headers={"Authorization": "Bearer s3cret"}
    )
    assert good.status_code == 201
    assert good.json()["name"] == "acme-web"


def test_health_open_when_token_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRIAGE_API_TOKEN", "s3cret")
    client = _client(tmp_path / "api.db")

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"ok": True}


def test_401_sends_www_authenticate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRIAGE_API_TOKEN", "s3cret")
    client = _client(tmp_path / "api.db")
    body = {"error": "unauthorized", "detail": "invalid or missing token"}

    missing = client.get("/engagements")
    assert missing.status_code == 401
    assert missing.json() == body
    assert missing.headers["www-authenticate"] == "Bearer"

    wrong = client.get("/engagements", headers={"Authorization": "Bearer nope"})
    assert wrong.status_code == 401
    assert wrong.json() == body
    assert wrong.headers["www-authenticate"] == "Bearer"


def test_bearer_scheme_is_case_insensitive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRIAGE_API_TOKEN", "s3cret")
    client = _client(tmp_path / "api.db")

    resp = client.get("/engagements", headers={"Authorization": "bearer s3cret"})
    assert resp.status_code == 200
    assert "engagements" in resp.json()


@pytest.mark.parametrize("token", [None, ""])
def test_token_unset_or_empty_still_fail_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str | None
) -> None:
    if token is None:
        monkeypatch.delenv("TRIAGE_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("TRIAGE_API_TOKEN", token)
    client = _client(tmp_path / "api.db")

    resp = client.get("/engagements")
    assert resp.status_code == 200
    assert "engagements" in resp.json()


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_check_bind_allows_loopback_without_token(host: str) -> None:
    from api.__main__ import check_bind

    check_bind(host, None)
    check_bind(host, "")


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "*", "10.0.0.4", "api.internal"])
def test_check_bind_refuses_non_loopback_without_token(host: str) -> None:
    from api.__main__ import check_bind

    for token in (None, ""):
        with pytest.raises(RuntimeError) as raised:
            check_bind(host, token)
        message = str(raised.value)
        assert "TRIAGE_API_TOKEN" in message
        assert host in message


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "0.0.0.0", "10.0.0.4"])
def test_check_bind_allows_any_host_with_token(host: str) -> None:
    from api.__main__ import check_bind

    check_bind(host, "s3cret")


def test_module_main_refuses_non_loopback_without_token() -> None:
    # Blank, not absent: python-dotenv skips keys already in the environment,
    # so this also stops a developer's .env token from making the child bind.
    env = dict(os.environ, TRIAGE_API_TOKEN="", TRIAGE_API_HOST="0.0.0.0")

    proc = subprocess.run(
        [sys.executable, "-m", "api"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=3,
    )

    assert proc.returncode != 0
    output = proc.stdout + proc.stderr
    assert "TRIAGE_API_TOKEN" in output
    assert "0.0.0.0" in output
    assert "ImportError" not in output
    assert "Address already in use" not in output


def test_review_accept_publishes(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_finding(db_path, "f1", "needs_review")

    resp = client.post("/findings/f1/review", json={"action": "accept"})

    assert resp.status_code == 200
    assert resp.json() == {"id": "f1", "status": "published"}
    assert _status_of(db_path, "f1") == "published"


@pytest.mark.parametrize("action", ["reject", "accept_risk"])
def test_review_reject_and_accept_risk_close(tmp_path: Path, action: str) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_finding(db_path, "f1", "needs_review")

    resp = client.post("/findings/f1/review", json={"action": action})

    assert resp.status_code == 200
    assert resp.json() == {"id": "f1", "status": "done"}
    assert _status_of(db_path, "f1") == "done"


def test_review_illegal_transition_leaves_row(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_finding(db_path, "f1", "done")

    resp = client.post("/findings/f1/review", json={"action": "accept"})

    assert resp.status_code == 409
    body = resp.json()
    assert body["error"] == "illegal_transition"
    assert "done" in body["detail"]
    assert "published" in body["detail"]
    assert _status_of(db_path, "f1") == "done"


def test_review_unknown_action_400(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_finding(db_path, "f1", "needs_review")

    resp = client.post("/findings/f1/review", json={"action": "burn"})

    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"
    assert _status_of(db_path, "f1") == "needs_review"


def test_review_missing_finding_404(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")

    resp = client.post("/findings/nope/review", json={"action": "accept"})

    assert resp.status_code == 404
    assert resp.json()["error"] == "not_found"


def test_review_lost_race_returns_409_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Someone else moves the row between the handler's SELECT and its write.

    Autocommit commits the flip immediately, so the handler's own
    `row["status"]` is stale by the time it reaches the write.
    """
    from api import routes_findings

    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_finding(db_path, "f1", "needs_review")

    real_get_finding = routes_findings._get_finding

    def racing_get_finding(conn, finding_id):
        row = real_get_finding(conn, finding_id)
        conn.execute("UPDATE findings SET status = 'done' WHERE id = ?", (finding_id,))
        return row

    monkeypatch.setattr(routes_findings, "_get_finding", racing_get_finding)

    resp = client.post("/findings/f1/review", json={"action": "accept"})

    assert resp.status_code == 409
    body = resp.json()
    assert body["error"] == "conflict"
    assert "f1" in body["detail"]
    assert "needs_review" in body["detail"]
    assert _status_of(db_path, "f1") == "done"


def test_review_route_writes_through_cas_status() -> None:
    import inspect

    from api import routes_findings

    source = inspect.getsource(routes_findings.review_finding)

    assert "cas_status(" in source
    assert "apply_transition" not in source
    assert "UPDATE findings" not in source


def test_validation_detail_names_the_field(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")

    resp = client.post("/engagements", json={"org": "acme"})

    assert resp.status_code == 400
    assert resp.json() == {
        "error": "invalid_request",
        "detail": "body.name: Field required",
    }


def test_validation_detail_reports_a_wrong_type(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")

    resp = client.post("/engagements", json={"name": 1, "org": "acme"})

    assert resp.status_code == 400
    assert resp.json()["detail"] == "body.name: Input should be a valid string"


def test_validation_detail_leaks_no_path_or_input(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")
    sentinel = "zqx-leak-canary-42"

    resp = client.post(
        "/engagements",
        json={"name": {"tok": sentinel}, "org": "acme", "policy_json": {}},
    )

    assert resp.status_code == 400
    body = resp.text
    assert str(REPO_ROOT) not in body
    assert 'File "' not in body
    assert getpass.getuser() not in body
    assert "errors.pydantic.dev" not in body
    assert sentinel not in body


def test_validation_detail_joins_every_error(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")

    resp = client.put("/policies", json={})

    assert resp.status_code == 400
    assert resp.json()["detail"] == "; ".join(
        f"body.{field}: Field required"
        for field in ("scope", "blast_radius", "budget", "models", "auto_publish")
    )


def test_validation_handler_does_not_stringify_the_exception() -> None:
    import inspect

    from api import app as app_module

    assert "str(exc)" not in inspect.getsource(app_module)


def test_run_events_is_503_with_retry_after(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1")

    resp = client.get("/runs/r1/events")

    assert resp.status_code == 503
    assert resp.json()["error"] == "unavailable"
    assert resp.headers["retry-after"] == "5"
    assert resp.headers["content-type"].startswith("application/json")


@pytest.mark.parametrize("status", ["queued", "running", "done", "cancelled"])
def test_run_events_503_for_every_run_status(tmp_path: Path, status: str) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1")
    with db.session(db_path) as conn:
        conn.execute("UPDATE runs SET status = ? WHERE id = 'r1'", (status,))

    resp = client.get("/runs/r1/events")

    assert resp.status_code == 503
    assert resp.json()["error"] == "unavailable"


def test_run_events_unknown_run_is_404(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")

    resp = client.get("/runs/nope/events")

    assert resp.status_code == 404
    assert resp.json()["error"] == "not_found"
    assert "retry-after" not in resp.headers


def test_run_events_401_before_503_when_token_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRIAGE_API_TOKEN", "s3cret")
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1")

    resp = client.get("/runs/r1/events")

    assert resp.status_code == 401
    assert resp.json()["error"] == "unauthorized"
    assert resp.headers["www-authenticate"] == "Bearer"


def test_policies_rejects_unknown_blast_radius(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")
    body = client.get("/policies").json()
    body["blast_radius"] = "nuke"

    resp = client.put("/policies", json=body)

    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"
    assert "blast_radius" in resp.json()["detail"]


def test_policies_accepts_closed_blast_radius(tmp_path: Path) -> None:
    client = _client(tmp_path / "api.db")
    body = client.get("/policies").json()
    body["blast_radius"] = "intrusive"

    resp = client.put("/policies", json=body)

    assert resp.status_code == 200
    assert resp.json()["blast_radius"] == "intrusive"


def test_list_findings_caps_at_500_in_id_order(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    from api.routes_findings import FINDINGS_LIST_CAP
    # Insert high ids first so a missing ORDER BY would surface f0500.
    rows = [
        (
            f"f{i:04d}",
            "https://github.com/acme/app.git",
            "deadbeefcafebabedeadbeefcafebabe",
            "rule.x",
            "src/a.py",
            i,
            "queued",
        )
        for i in range(FINDINGS_LIST_CAP, -1, -1)
    ]
    with db.session(db_path) as conn:
        conn.executemany(
            "INSERT INTO findings "
            "(id, repo_url, sha, rule_id, file, line, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )

    listed = client.get("/findings")
    assert listed.status_code == 200
    findings = listed.json()["findings"]
    ids = [row["id"] for row in findings]
    assert len(ids) == FINDINGS_LIST_CAP
    assert ids == sorted(ids)
    assert ids[0] == "f0000"
    assert f"f{FINDINGS_LIST_CAP:04d}" not in ids


def _seed_spans(db_path: Path, rows: list[tuple[str, str, str, str, str, str, str]]) -> None:
    with db.session(db_path) as conn:
        conn.executemany(
            "INSERT INTO tool_spans "
            "(id, run_id, agent, tool, args_hash, result_sha256, t) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


def test_get_run_returns_spans_oldest_first(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1", "running")
    _seed_spans(
        db_path,
        [
            ("s2", "r1", "hunter", "http", "a2", "r2", "2026-09-08T00:00:02+00:00"),
            ("s1", "r1", "recon", "read", "a1", "r1", "2026-09-08T00:00:01+00:00"),
        ],
    )

    body = client.get("/runs/r1").json()

    assert [s["id"] for s in body["spans"]] == ["s1", "s2"]
    assert body["spans"][0] == {
        "id": "s1",
        "agent": "recon",
        "tool": "read",
        "args_hash": "a1",
        "result_sha256": "r1",
        "t": "2026-09-08T00:00:01+00:00",
    }


def test_get_run_spans_cap_keeps_the_newest(tmp_path: Path) -> None:
    from api.routes_runs import RUN_SPANS_CAP

    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1", "running")
    _seed_spans(
        db_path,
        [
            (
                f"s{i:04d}",
                "r1",
                "recon",
                "read",
                "a",
                "r",
                f"2026-09-08T00:00:00.{i:04d}+00:00",
            )
            for i in range(RUN_SPANS_CAP + 1)
        ],
    )

    spans = client.get("/runs/r1").json()["spans"]
    ids = [s["id"] for s in spans]

    assert len(ids) == RUN_SPANS_CAP
    assert ids == sorted(ids)
    assert ids[0] == "s0001"
    assert "s0000" not in ids


def test_a_span_without_a_timestamp_reads_as_the_oldest(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1", "running")
    with db.session(db_path) as conn:
        conn.executemany(
            "INSERT INTO tool_spans "
            "(id, run_id, agent, tool, args_hash, result_sha256, t) "
            "VALUES (?, 'r1', 'recon', 'read', 'a', 'r', ?)",
            [("s1", "2026-09-08T00:00:01+00:00"), ("s0", None)],
        )

    spans = client.get("/runs/r1").json()["spans"]

    assert [s["id"] for s in spans] == ["s0", "s1"]
    assert spans[0]["t"] is None


def test_run_spans_are_scoped_and_absent_from_the_run_list(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1", "running")
    with db.session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO runs (
              id, engagement_id, mode, playbook, repo, sha, status, budget_spent_usd
            ) VALUES ('r2', 'e1', 'triage', 'web-app.v1', 'acme/app', 'deadbeef', 'queued', 0)
            """
        )
    _seed_spans(
        db_path,
        [
            ("s1", "r1", "recon", "read", "a1", "h1", "2026-09-08T00:00:01+00:00"),
            ("s2", "r2", "recon", "read", "a2", "h2", "2026-09-08T00:00:02+00:00"),
        ],
    )

    assert [s["id"] for s in client.get("/runs/r1").json()["spans"]] == ["s1"]

    listed = client.get("/engagements/e1/runs").json()["runs"]
    assert len(listed) == 2
    for run in listed:
        assert "spans" not in run
        assert "budget_limit_usd" not in run


@pytest.mark.parametrize(
    ("policy_json", "expected"),
    [
        ('{"budget_usd": 12.5}', 12.5),
        ("{}", None),
        ('{"budget_usd": "lots"}', None),
        ('{"budget_usd": null}', None),
        ('{"budget_usd": true}', None),
        ('{"budget_usd": 0}', None),
        ('{"budget_usd": -5}', None),
        ("[]", None),
        ("not json", None),
    ],
)
def test_run_budget_limit_comes_from_the_engagement_policy(
    tmp_path: Path, policy_json: str, expected: float | None
) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    _seed_run(db_path, "r1", "running", policy_json=policy_json)

    body = client.get("/runs/r1").json()

    assert body["budget_limit_usd"] == expected
    assert body["budget_spent_usd"] == 0


def test_run_events_no_longer_streams() -> None:
    import inspect

    from api import routes_runs

    source = inspect.getsource(routes_runs)

    assert "StreamingResponse" not in source
    assert "AsyncIterator" not in source


def _new_engagement(client, name: str) -> str:
    created = client.post("/engagements", json={"name": name, "org": "acme"})
    assert created.status_code == 201
    return created.json()["id"]


def _insert_run(
    db_path: Path, run_id: str, engagement_id: str, started_at: str | None = None
) -> None:
    with db.session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO runs (
              id, engagement_id, mode, playbook, repo, sha, status, started_at
            ) VALUES (?, ?, 'triage', 'web-app.v1', 'acme/app', 'deadbeef', 'queued', ?)
            """,
            (run_id, engagement_id, started_at),
        )


def _insert_findings(db_path: Path, run_id: str | None, ids: list[str]) -> None:
    with db.session(db_path) as conn:
        conn.executemany(
            "INSERT INTO findings "
            "(id, repo_url, sha, rule_id, file, line, status, run_id) "
            "VALUES (?, 'https://github.com/acme/app.git', 'deadbeef', "
            "'rule.x', 'src/a.py', 1, 'queued', ?)",
            [(finding_id, run_id) for finding_id in ids],
        )


def _listed_by_id(client) -> dict[str, dict]:
    listed = client.get("/engagements")
    assert listed.status_code == 200
    return {item["id"]: item for item in listed.json()["engagements"]}


def test_engagement_list_summary_empty(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    eng = _new_engagement(client, "empty")

    item = _listed_by_id(client)[eng]
    assert item["last_run"] is None
    assert item["finding_count"] == 0


def test_engagement_list_summary_last_run_is_latest_inserted(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    eng = _new_engagement(client, "acme-web")
    # Ordering by id or by started_at DESC would both pick "zzA".
    _insert_run(db_path, "zzA", eng, started_at="2026-09-08T00:00:00+00:00")
    _insert_run(db_path, "aaB", eng, started_at=None)

    last_run = _listed_by_id(client)[eng]["last_run"]
    assert last_run["id"] == "aaB"
    assert last_run["status"] == "queued"
    assert last_run["started_at"] is None
    assert set(last_run) == {"id", "status", "started_at"}


def test_engagement_list_summary_counts_through_runs(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    eng_x = _new_engagement(client, "x")
    eng_y = _new_engagement(client, "y")
    _insert_run(db_path, "run_x", eng_x)
    _insert_run(db_path, "run_y", eng_y)
    _insert_findings(db_path, "run_x", ["fx1", "fx2"])
    _insert_findings(db_path, "run_y", ["fy1"])
    _insert_findings(db_path, None, ["f_csv"])
    _insert_findings(db_path, "run_missing", ["f_orphan"])

    listed = _listed_by_id(client)
    assert listed[eng_x]["finding_count"] == 2
    assert listed[eng_y]["finding_count"] == 1


def test_engagement_list_summary_runs_without_findings_count_zero(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    eng = _new_engagement(client, "idle")
    _insert_run(db_path, "run_1", eng)
    _insert_run(db_path, "run_2", eng)

    item = _listed_by_id(client)[eng]
    assert item["finding_count"] == 0
    assert item["last_run"] is not None


def test_engagement_list_summary_count_is_uncapped(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    eng = _new_engagement(client, "big")
    _insert_run(db_path, "run_big", eng)
    _insert_findings(db_path, "run_big", [f"f{i:04d}" for i in range(501)])

    assert _listed_by_id(client)[eng]["finding_count"] == 501


def test_engagement_summary_get_by_id_shape_unchanged(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    client = _client(db_path)
    eng = _new_engagement(client, "acme-web")
    _insert_run(db_path, "run_1", eng)

    got = client.get(f"/engagements/{eng}")
    assert got.status_code == 200
    assert set(got.json()) == {"id", "name", "org", "policy_json", "created_at"}
