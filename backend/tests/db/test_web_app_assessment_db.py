"""웹 애플리케이션(URL) 진단: 기준표, 웹 자산, 차수 생성·입력·완료, 이행점검, 권한, 대장 webapp."""

import uuid

import psycopg
import pytest
from psycopg.types.json import Jsonb

from tests.db.helpers import _member, _new_id, as_role
from tests.db.test_assessment_upload import SHA, _log


@pytest.fixture
def team(db: psycopg.Connection) -> dict[str, uuid.UUID]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    other = _new_id(db, "insert into tenants (name) values ('다른 회사') returning id")
    return {
        "tenant": tenant,
        "other": other,
        "owner": _member(db, tenant, "owner"),
        "operator": _member(db, tenant, "operator"),
        "viewer": _member(db, tenant, "viewer"),
        "outsider": _member(db, other, "owner"),
    }


def _asset(db: psycopg.Connection, team: dict[str, uuid.UUID], url: str) -> uuid.UUID:
    with as_role(db, "authenticated", team["operator"]):
        row = db.execute(
            "select public.upsert_webapp_asset(%s, %s, '203.0.113.10', '고객 서비스')",
            (team["tenant"], url),
        ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _run(db: psycopg.Connection, team: dict[str, uuid.UUID], assets: list[uuid.UUID]) -> uuid.UUID:
    with as_role(db, "authenticated", team["operator"]):
        row = db.execute(
            "select public.create_web_assessment(%s, '2026 웹 점검', %s)", (team["tenant"], assets)
        ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _result(db: psycopg.Connection, run: uuid.UUID, asset: uuid.UUID, code: str) -> uuid.UUID:
    return _new_id(
        db,
        "select id from inspection_item_results "
        "where assessment_run_id = %s and asset_id = %s and item_code = %s",
        (run, asset, code),
    )


def _judge_rest(db: psycopg.Connection, run: uuid.UUID) -> None:
    """미점검 항목을 모두 양호로 판정한다(작업자 권한으로 부른다)."""
    rows = db.execute(
        "select id from inspection_item_results where assessment_run_id = %s and judged_at is null",
        (run,),
    ).fetchall()
    for (rid,) in rows:
        db.execute("select public.save_web_finding(%s, 'good')", (rid,))


def _image(db: psycopg.Connection, tenant: uuid.UUID, run: uuid.UUID) -> str:
    path = f"{tenant}/{run}/{uuid.uuid4()}.png"
    db.execute("insert into storage.objects (bucket_id, name) values ('web-findings', %s)", (path,))
    return path


def test_guidelines_are_21_kisa_items(db: psycopg.Connection) -> None:
    rows = db.execute(
        "select item_code, ref_code, risk_level::text from compliance_guidelines "
        "where category = 'web_application' order by item_code"
    ).fetchall()
    assert len(rows) == 21
    assert rows[0] == ("WA-01", "CI", "high")
    assert rows[1][:2] == ("WA-02", "SI")
    assert rows[-1][:2] == ("WA-21", "WM")
    assert {r[2] for r in rows} == {"high"}


def test_normalize_url(db: psycopg.Connection) -> None:
    def norm(url: str) -> str | None:
        row = db.execute("select private.normalize_web_url(%s)", (url,)).fetchone()
        assert row is not None
        return None if row[0] is None else str(row[0])

    assert norm("https://WWW.Example.com/Admin/main/?a=1#x") == "www.example.com/Admin/main"
    assert norm("www.example.com/") == "www.example.com"
    assert norm("http://10.0.0.1:8080/app") == "10.0.0.1:8080/app"
    assert norm("not a url") is None
    assert norm("") is None


def test_flow_input_complete_and_recheck(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    a1 = _asset(db, team, "https://www.example.com")
    a2 = _asset(db, team, "www.example.com/admin")
    assert _asset(db, team, "http://www.example.com/") == a1  # 같은 URL 은 같은 자산
    run = _run(db, team, [a1, a2])

    status = db.execute(
        "select kind, status::text, total_assets from assessment_runs where id = %s", (run,)
    ).fetchone()
    assert status == ("web", "parsing", 2)
    count = db.execute(
        "select count(*), count(*) filter (where judged_at is null) "
        "from inspection_item_results where assessment_run_id = %s",
        (run,),
    ).fetchone()
    assert count == (42, 42)  # 모두 미점검으로 시작

    sqli = _result(db, run, a1, "WA-02")
    xss = _result(db, run, a2, "WA-06")
    image = _image(db, team["tenant"], run)
    steps = [
        {"description": "검색란에 특수문자 입력", "image_path": image},
        {"description": "에러 메시지에 쿼리 노출 확인", "image_path": None},
    ]
    with as_role(db, "authenticated", team["operator"]):
        db.execute(
            "select public.save_web_finding(%s, 'vulnerable', '검색', %s, 'keyword', "
            "'SQL 쿼리 입력 검증 미흡', '입력값 검증', '없음', %s)",
            (sqli, "https://www.example.com/search", Jsonb(steps)),
        )
        db.execute("select public.save_web_finding(%s, 'vulnerable')", (xss,))
        # 미점검 항목이 남아 있으면 완료할 수 없다(42 - 판정 2 = 40건)
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="40건"), db.transaction():
            db.execute("select public.complete_web_assessment(%s)", (run,))
        _judge_rest(db, run)
        # 내용 요약이 없는 취약 항목이 있으면 완료할 수 없다
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="1건"), db.transaction():
            db.execute("select public.complete_web_assessment(%s)", (run,))
        db.execute(
            "select public.save_web_finding(%s, 'vulnerable', '게시판', '', 'q', "
            "'스크립트 실행 가능')",
            (xss,),
        )
        db.execute(
            "select public.save_web_finding(%s, 'na')",
            (_result(db, run, a2, "WA-17"),),
        )
        done = db.execute("select public.complete_web_assessment(%s)", (run,)).fetchone()
    assert done is not None and done[0]["vulnerable_items"] == 2

    row = db.execute(
        "select status::text, vulnerable_items_count from assessment_runs where id = %s", (run,)
    ).fetchone()
    assert row == ("completed", 2)
    scores = db.execute(
        "select item_code, calculated_risk_score from inspection_item_results "
        "where assessment_run_id = %s and final_status = 'vulnerable' order by item_code",
        (run,),
    ).fetchall()
    assert [s[0] for s in scores] == ["WA-02", "WA-06"]
    assert all(s[1] > 0 for s in scores)
    tasks = db.execute(
        "select item_code from remediation_tasks where tenant_id = %s order by item_code",
        (team["tenant"],),
    ).fetchall()
    assert [t[0] for t in tasks] == ["WA-02", "WA-06"]
    saved = db.execute(
        "select ord, description, image_path from web_finding_steps "
        "where result_id = %s order by ord",
        (sqli,),
    ).fetchall()
    assert saved == [
        (1, "검색란에 특수문자 입력", image),
        (2, "에러 메시지에 쿼리 노출 확인", None),
    ]

    with as_role(db, "authenticated", team["operator"]):
        # 완료 뒤 판정은 '판정 변경'으로만
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState), db.transaction():
            db.execute("select public.save_web_finding(%s, 'good')", (sqli,))
        # 발견 내용 수정·이행점검은 가능
        db.execute(
            "select public.save_web_finding(%s, 'vulnerable', '검색', '', 'keyword', '요약 수정')",
            (sqli,),
        )
        db.execute("select public.set_web_recheck(%s, 'good')", (sqli,))
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState), db.transaction():
            db.execute("select public.complete_web_assessment(%s)", (run,))
    recheck = db.execute(
        "select summary, recheck_status::text, rechecked_by is not null from web_findings "
        "where result_id = %s",
        (sqli,),
    ).fetchone()
    assert recheck == ("요약 수정", "good", True)


def test_draft_status_change_removes_finding(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    a1 = _asset(db, team, "www.example.com")
    run = _run(db, team, [a1])
    rid = _result(db, run, a1, "WA-01")
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.save_web_finding(%s, 'vulnerable', '', '', '', '요약')", (rid,))
        db.execute("select public.save_web_finding(%s, 'good')", (rid,))
        db.execute("select public.set_web_assessment_target(%s, %s, false)", (run, a1))
    assert db.execute("select count(*) from web_findings").fetchone() == (0,)
    total = db.execute("select total_assets from assessment_runs where id = %s", (run,)).fetchone()
    assert total == (0,)
    with (
        as_role(db, "authenticated", team["operator"]),
        pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="대상"),
        db.transaction(),
    ):
        db.execute("select public.complete_web_assessment(%s)", (run,))


def test_permissions_and_isolation(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    a1 = _asset(db, team, "www.example.com")
    run = _run(db, team, [a1])
    rid = _result(db, run, a1, "WA-01")
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.save_web_finding(%s, 'vulnerable', '', '', '', '요약')", (rid,))

    for who in ("viewer", "outsider"):
        with as_role(db, "authenticated", team[who]):
            for query, params in (
                ("select public.upsert_webapp_asset(%s, 'x.example.com')", (team["tenant"],)),
                ("select public.create_web_assessment(%s, 't', %s)", (team["tenant"], [a1])),
                ("select public.save_web_finding(%s, 'good')", (rid,)),
                ("select public.complete_web_assessment(%s)", (run,)),
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
                    db.execute(query, params)

    # 열람자는 같은 회사 발견 내용을 보고, 다른 회사는 못 본다
    with as_role(db, "authenticated", team["viewer"]):
        assert db.execute("select count(*) from web_findings").fetchone() == (1,)
    with as_role(db, "authenticated", team["outsider"]):
        assert db.execute("select count(*) from web_findings").fetchone() == (0,)
        assert db.execute("select count(*) from web_finding_steps").fetchone() == (0,)
    with (
        as_role(db, "authenticated", team["operator"]),
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        db.transaction(),
    ):
        db.execute("insert into web_findings (result_id) values (%s)", (rid,))
    with as_role(db, "anon"), pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
        db.execute("select count(*) from web_findings")


def test_rejects_non_web_targets_and_queue(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    server = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) "
        "values (%s, 'srv01', 'linux') returning id",
        (team["tenant"],),
    )
    with (
        as_role(db, "authenticated", team["operator"]),
        pytest.raises(psycopg.errors.InvalidParameterValue, match="웹 자산"),
        db.transaction(),
    ):
        db.execute("select public.create_web_assessment(%s, 't', %s)", (team["tenant"], [server]))
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="URL"), db.transaction():
            db.execute("select public.upsert_webapp_asset(%s, 'bad url')", (team["tenant"],))
    run = _run(db, team, [_asset(db, team, "www.example.com")])
    with pytest.raises(psycopg.errors.CheckViolation), db.transaction():
        db.execute("update assessment_runs set status = 'queued' where id = %s", (run,))


def test_image_path_must_exist_in_run_folder(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    a1 = _asset(db, team, "www.example.com")
    run = _run(db, team, [a1])
    rid = _result(db, run, a1, "WA-03")
    missing = [{"description": "단계", "image_path": f"{team['tenant']}/{run}/{uuid.uuid4()}.png"}]
    wrong = [{"description": "단계", "image_path": f"{team['other']}/{run}/{uuid.uuid4()}.png"}]
    with as_role(db, "authenticated", team["operator"]):
        for steps, message in ((missing, "저장소에 없습니다"), (wrong, "경로")):
            with (
                pytest.raises(psycopg.errors.InvalidParameterValue, match=message),
                db.transaction(),
            ):
                db.execute(
                    "select public.save_web_finding("
                    "%s, 'vulnerable', '', '', '', '요약', '', '', %s)",
                    (rid, Jsonb(steps)),
                )


def test_storage_upload_policy(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    run = _run(db, team, [_asset(db, team, "www.example.com")])
    ok = f"{team['tenant']}/{run}/{uuid.uuid4()}.png"
    insert = "insert into storage.objects (bucket_id, name) values ('web-findings', %s)"
    with as_role(db, "authenticated", team["operator"]):
        db.execute(insert, (ok,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute(insert, (f"{team['tenant']}/{uuid.uuid4()}/{uuid.uuid4()}.png",))
    with as_role(db, "authenticated", team["viewer"]):
        assert db.execute(
            "select count(*) from storage.objects where name = %s", (ok,)
        ).fetchone() == (1,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.transaction():
            db.execute(insert, (f"{team['tenant']}/{run}/{uuid.uuid4()}.png",))
    with as_role(db, "authenticated", team["outsider"]):
        assert db.execute(
            "select count(*) from storage.objects where name = %s", (ok,)
        ).fetchone() == (0,)


def test_register_webapp_sheet(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    rows = [
        {
            "row": 2,
            "hostname": "https://www.example.com/",
            "ip": "203.0.113.5",
            "purpose": "고객 서비스",
        },
        {"row": 3, "hostname": "www.example.com", "ip": "203.0.113.5"},
        {"row": 4, "hostname": "잘못된 주소 입니다"},
        {"row": 5, "hostname": "admin.example.com/login", "ip": "not-ip"},
    ]
    with as_role(db, "authenticated", team["owner"]):
        result = db.execute(
            "select public.import_asset_register("
            "%s, 'webapp', %s, true, '대장.xlsx', '06. 웹_앱 서비스')",
            (team["tenant"], Jsonb(rows)),
        ).fetchone()
    assert result is not None
    out = result[0]
    assert out["inserted"] == 2
    reasons = sorted(s["reason"] for s in out["skipped"])
    assert reasons == ["URL 형식 오류", "파일 안에서 호스트명 중복"]
    assets = db.execute(
        "select hostname, ip_address, os_type::text, purpose from assets "
        "where tenant_id = %s order by hostname",
        (team["tenant"],),
    ).fetchall()
    assert assets == [
        ("admin.example.com/login", None, "webapp", None),
        ("www.example.com", "203.0.113.5", "webapp", "고객 서비스"),
    ]
    kind = db.execute("select kind, os_type::text from asset_register_imports").fetchone()
    assert kind == ("webapp", "webapp")


def test_draft_run_can_be_deleted(db: psycopg.Connection, team: dict[str, uuid.UUID]) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    with as_role(db, "authenticated", team["operator"]):
        db.execute(
            "select public.save_web_finding(%s, 'vulnerable', '', '', '', '요약')",
            (_result(db, run, asset, "WA-03"),),
        )
        check = db.execute("select public.get_run_delete_check(%s)", (run,)).fetchone()
        assert check is not None and check[0]["blocker"] is None
        assert check[0]["result_count"] == 21
        db.execute("select public.delete_assessment_run(%s, '잘못 만든 차수')", (run,))
    row = db.execute(
        "select deleted_at is not null from assessment_runs where id = %s", (run,)
    ).fetchone()
    assert row == (True,)
    logged = db.execute(
        "select result_count from assessment_run_deletions where assessment_run_id = %s", (run,)
    ).fetchone()
    assert logged == (21,)


def test_script_runs_in_progress_still_cannot_be_deleted(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    run = _new_id(
        db,
        "insert into assessment_runs (tenant_id, title, status) "
        "values (%s, '스크립트', 'parsing') returning id",
        (team["tenant"],),
    )
    with as_role(db, "authenticated", team["operator"]):
        check = db.execute("select public.get_run_delete_check(%s)", (run,)).fetchone()
        assert check is not None and check[0]["blocker"] == "in_progress"
        with (
            pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState),
            db.transaction(),
        ):
            db.execute("select public.delete_assessment_run(%s, '사유')", (run,))


def test_screenshot_delete_only_while_drafting(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    first = _image(db, team["tenant"], run)
    second = _image(db, team["tenant"], run)
    delete = "delete from storage.objects where bucket_id = 'web-findings' and name = %s"
    with as_role(db, "authenticated", team["viewer"]):
        assert db.execute(delete, (first,)).rowcount == 0
    with as_role(db, "authenticated", team["outsider"]):
        assert db.execute(delete, (first,)).rowcount == 0
    with as_role(db, "authenticated", team["operator"]):
        assert db.execute(delete, (first,)).rowcount == 1
        _judge_rest(db, run)
        db.execute("select public.complete_web_assessment(%s)", (run,))
        assert db.execute(delete, (second,)).rowcount == 0


def test_web_and_server_assets_may_share_a_name(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    """서버 호스트명이 서비스 도메인과 같아도 웹 자산(URL)을 원래 이름 그대로 따로 만든다."""
    server = _new_id(
        db,
        "insert into assets (tenant_id, hostname, os_type) "
        "values (%s, 'www.example.com', 'linux') returning id",
        (team["tenant"],),
    )
    web = _asset(db, team, "https://www.example.com")
    assert web != server
    assert _asset(db, team, "www.example.com") == web  # 웹끼리는 여전히 하나

    rows = [{"row": 2, "hostname": "www.example.com", "ip": "203.0.113.9"}]
    with as_role(db, "authenticated", team["owner"]):
        result = db.execute(
            "select public.import_asset_register("
            "%s, 'webapp', %s, true, '대장.xlsx', '06. 웹_앱 서비스')",
            (team["tenant"], Jsonb(rows)),
        ).fetchone()
        server_rows = [{"row": 2, "hostname": "www.example.com", "os_version": "Rocky 9"}]
        server_result = db.execute(
            "select public.import_asset_register(%s, 'server', %s, true, '대장.xlsx', '01. 서버')",
            (team["tenant"], Jsonb(server_rows)),
        ).fetchone()
    assert result is not None and result[0]["skipped"] == [] and result[0]["updated"] == 1
    assert server_result is not None and server_result[0]["skipped"] == []

    # 결과 파일 호스트명이 웹 자산 URL 과 같아도 웹 자산을 서버로 바꾸지 않는다
    run = uuid.uuid4()
    log = _log(team["tenant"], run, "srv.txt", hostname="www.example.com", os_type="linux")
    other = _log(team["tenant"], run, "new.txt", hostname="admin.example.com", os_type="linux")
    _asset(db, team, "admin.example.com")
    with as_role(db, "authenticated", team["operator"]):
        db.execute(
            "select public.register_assessment_upload(%s, %s, 't', %s, %s, false)",
            (run, team["tenant"], SHA, Jsonb([log, other])),
        )
    kinds = db.execute(
        "select hostname, os_type::text, ip_address from assets where tenant_id = %s "
        "order by hostname, os_type",
        (team["tenant"],),
    ).fetchall()
    assert kinds == [
        ("admin.example.com", "linux", None),
        ("admin.example.com", "webapp", "203.0.113.10"),
        ("www.example.com", "linux", None),
        ("www.example.com", "webapp", "203.0.113.9"),
    ]
    linked = db.execute(
        "select a.os_type::text from diagnostic_logs l join assets a on a.id = l.asset_id "
        "where l.assessment_run_id = %s",
        (run,),
    ).fetchall()
    assert sorted(r[0] for r in linked) == ["linux", "linux"]
    # 같은 종류끼리는 여전히 하나뿐
    with pytest.raises(psycopg.errors.UniqueViolation), db.transaction():
        db.execute(
            "insert into assets (tenant_id, hostname, os_type) "
            "values (%s, 'www.example.com', 'webapp')",
            (team["tenant"],),
        )
    with pytest.raises(psycopg.errors.UniqueViolation), db.transaction():
        db.execute(
            "insert into assets (tenant_id, hostname, os_type) "
            "values (%s, 'www.example.com', 'windows')",
            (team["tenant"],),
        )


def test_judgement_is_recorded_and_retargeting_resets_it(
    db: psycopg.Connection, team: dict[str, uuid.UUID]
) -> None:
    """판정 시각·판정자를 남기고, 대상에서 뺐다가 다시 넣은 URL 은 다시 미점검이 된다."""
    asset = _asset(db, team, "www.example.com")
    run = _run(db, team, [asset])
    rid = _result(db, run, asset, "WA-05")
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.save_web_finding(%s, 'good')", (rid,))
    judged = db.execute(
        "select i.judged_at is not null, u.auth_user_id from inspection_item_results i "
        "join users u on u.id = i.judged_by where i.id = %s",
        (rid,),
    ).fetchone()
    assert judged == (True, team["operator"])
    with as_role(db, "authenticated", team["operator"]):
        db.execute("select public.set_web_assessment_target(%s, %s, false)", (run, asset))
        db.execute("select public.set_web_assessment_target(%s, %s, true)", (run, asset))
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="21건"), db.transaction():
            db.execute("select public.complete_web_assessment(%s)", (run,))
