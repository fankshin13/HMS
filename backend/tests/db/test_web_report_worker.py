"""웹 취약점 진단 결과보고서: 웹 차수는 5종 10개 파일, 화면 캡처 삽입, 다른 차수는 그대로 8개."""

import io
import uuid
import zipfile
from datetime import UTC, datetime

import psycopg
from PIL import Image as PilImage
from psycopg.types.json import Jsonb

from modules.renderer.model import report_types
from modules.worker.reports import generate_reports, load_report_data
from tests.db.helpers import _member, _new_id, as_role
from tests.db.test_report_worker import MemoryStore

NOW = datetime(2026, 12, 12, 3, 0, tzinfo=UTC)


def _png(width: int = 400, height: int = 300) -> bytes:
    out = io.BytesIO()
    PilImage.new("RGB", (width, height), (200, 30, 30)).save(out, format="PNG")
    return out.getvalue()


class MemoryImages:
    def __init__(self, objects: dict[str, bytes]) -> None:
        self.objects = objects
        self.read: list[str] = []

    def get(self, path: str) -> bytes:
        self.read.append(path)
        if path not in self.objects:
            raise FileNotFoundError(path)
        return self.objects[path]


def _web_run(db: psycopg.Connection) -> tuple[uuid.UUID, uuid.UUID, dict[str, bytes]]:
    tenant = _new_id(db, "insert into tenants (name) values ('보안팀') returning id")
    operator = _member(db, tenant, "operator")
    with as_role(db, "authenticated", operator):
        assets = [
            db.execute(
                "select public.upsert_webapp_asset(%s, %s, '203.0.113.10', '고객 서비스')",
                (tenant, url),
            ).fetchone()
            for url in ("https://www.example.com", "https://www.example.com/admin")
        ]
        ids = [uuid.UUID(str(a[0])) for a in assets if a is not None]
        row = db.execute(
            "select public.create_web_assessment(%s, '2026 웹 점검', %s)", (tenant, ids)
        ).fetchone()
    assert row is not None
    run = uuid.UUID(str(row[0]))

    good = f"{tenant}/{run}/{uuid.uuid4()}.png"
    missing = f"{tenant}/{run}/{uuid.uuid4()}.png"
    for path in (good, missing):
        db.execute(
            "insert into storage.objects (bucket_id, name) values ('web-findings', %s)", (path,)
        )
    sqli = _new_id(
        db,
        "select id from inspection_item_results "
        "where assessment_run_id = %s and asset_id = %s and item_code = 'WA-02'",
        (run, ids[0]),
    )
    steps = [
        {"description": "검색란에 특수문자 입력", "image_path": good},
        {"description": "에러 메시지 확인", "image_path": missing},
        {"description": "쿼리 결과 노출 확인", "image_path": None},
    ]
    with as_role(db, "authenticated", operator):
        db.execute(
            "select public.save_web_finding(%s, 'vulnerable', '검색', %s, 'keyword', "
            "'SQL 쿼리 입력 검증 미흡', '입력값 검증', '없음', %s)",
            (sqli, "https://www.example.com/search", Jsonb(steps)),
        )
        rest = db.execute(
            "select id from inspection_item_results "
            "where assessment_run_id = %s and judged_at is null",
            (run,),
        ).fetchall()
        for (rid,) in rest:
            db.execute("select public.save_web_finding(%s, 'good')", (rid,))
        db.execute("select public.complete_web_assessment(%s)", (run,))
        db.execute("select public.set_web_recheck(%s, 'good')", (sqli,))
    return tenant, run, {good: _png()}


def test_web_run_report_data(db: psycopg.Connection) -> None:
    tenant, run, objects = _web_run(db)
    images = MemoryImages(objects)
    data = load_report_data(db, run, tenant, NOW, images=images)

    assert data.web is not None
    assert report_types(data)[-1] == "web" and len(report_types(data)) == 5
    assert len(data.web.guides) == 21 and data.web.guides[0].ref_code == "CI"
    assert [t.url for t in data.web.targets] == ["www.example.com", "www.example.com/admin"]
    first = data.web.targets[0]
    assert (first.ip_address, first.service_name) == ("203.0.113.10", "고객 서비스")
    assert len(first.results) == 21 and first.results[0].code == "WA-01"
    assert [f.code for f in first.findings] == ["WA-02"]
    finding = first.findings[0]
    assert (finding.summary, finding.recheck) == ("SQL 쿼리 입력 검증 미흡", "good")
    loaded, failed, none = finding.steps
    assert loaded.image_png is not None and loaded.image_png.startswith(b"\x89PNG")
    assert failed.image_png is None and failed.image_missing
    assert none.image_png is None and not none.image_missing
    assert data.web.targets[1].findings == []
    assert all(p.startswith(f"{tenant}/{run}/") for p in images.read)


def test_foreign_image_paths_are_not_read(db: psycopg.Connection) -> None:
    tenant, run, objects = _web_run(db)
    db.execute(
        "update web_finding_steps set image_path = %s where image_path is not null",
        (f"{uuid.uuid4()}/{run}/x.png",),
    )
    images = MemoryImages(objects)
    data = load_report_data(db, run, tenant, NOW, images=images)
    assert images.read == []
    assert data.web is not None
    assert all(s.image_missing for s in data.web.targets[0].findings[0].steps[:2])


def test_web_run_generates_thirteen_files(db: psycopg.Connection) -> None:
    tenant, run, objects = _web_run(db)
    db.execute(
        "insert into report_jobs (assessment_run_id, tenant_id, status) "
        "values (%s, %s, 'rendering')",
        (run, tenant),
    )
    store = MemoryStore()
    summary = generate_reports(
        db, run, tenant, store, now=NOW, parallel=False, images=MemoryImages(objects)
    )
    assert (summary.status, summary.files) == ("completed", 13)  # 5종 × 2 + HWPX 3종
    names = sorted(p.rsplit("/", 1)[1] for p in store.objects)
    assert "web.docx" in names and "web.pdf" in names
    docx = store.objects[f"{tenant}/{run}/web.docx"][0]
    with zipfile.ZipFile(io.BytesIO(docx)) as z:
        media = [n for n in z.namelist() if n.startswith("word/media/")]
        body = z.read("word/document.xml").decode()
    assert len(media) == 1  # 불러온 화면 캡처 1장
    assert "SQL 쿼리 입력 검증 미흡" in body and "화면 캡처를 불러오지 못했습니다" in body
    assert store.objects[f"{tenant}/{run}/web.pdf"][0].startswith(b"%PDF")
    rows = db.execute(
        "select count(*) from generated_reports where assessment_run_id = %s", (run,)
    ).fetchone()
    assert rows == (13,)
