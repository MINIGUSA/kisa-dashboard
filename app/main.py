"""KISA 점검 결과 대시보드 — 점검 결과(JSON)를 받아 저장하고 서버별 현황·변화를 보여 준다."""
import hmac
import json
import os
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from . import feeds, status
from .cve import SEVERITIES, BadCve, by_package, monthly, parse_upload
from .ingest import RESULTS, BadScan, diff, parse_scan

HERE = Path(__file__).parent
VERSION = os.environ.get("APP_VERSION", "dev")
MAX_BODY = 5 * 1024 * 1024
SERVER_NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")


@asynccontextmanager
async def lifespan(_app):
    init_db()          # 시작할 때 한 번: 테이블 준비
    stop = feeds.start(db)     # 공개 취약점 데이터(KEV, EPSS) 주기 갱신
    yield
    stop.set()


app = FastAPI(title="KISA Dashboard", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(RESULTS=RESULTS, SEVERITIES=SEVERITIES, VERSION=VERSION, KINDS=status.KINDS)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           SERIAL PRIMARY KEY,
    server       TEXT NOT NULL,
    host         TEXT NOT NULL,
    os           TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    started_at   TIMESTAMPTZ NOT NULL,
    finished_at  TIMESTAMPTZ NOT NULL,
    uploaded_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    total        INT NOT NULL,
    counts       JSONB NOT NULL,
    UNIQUE (server, started_at)
);
CREATE TABLE IF NOT EXISTS results (
    scan_id  INT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    item_id  TEXT NOT NULL,
    title    TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    result   TEXT NOT NULL,
    reason   TEXT NOT NULL,
    fixable  BOOLEAN NOT NULL,
    evidence JSONB NOT NULL,
    PRIMARY KEY (scan_id, item_id)
);
"""


def dsn():
    e = os.environ
    return (f"host={e.get('DB_HOST', 'db')} port={e.get('DB_PORT', '5432')} dbname={e.get('DB_NAME', 'kisa')} "
            f"user={e.get('DB_USER', 'kisa')} password={e['DB_PASSWORD']} connect_timeout=5")


@contextmanager
def db():
    with psycopg.connect(dsn(), row_factory=dict_row) as conn:
        yield conn


def init_db():
    """DB 가 아직 준비 중일 수 있으므로 잠깐 기다리며 테이블을 만든다."""
    last = None
    for _ in range(30):
        try:
            with db() as c:
                c.execute(SCHEMA)
                c.execute(feeds.SCHEMA)
                c.execute(status.SCHEMA)
            return
        except psycopg.OperationalError as e:
            last = e
            time.sleep(2)
    raise RuntimeError(f"DB 에 연결하지 못했습니다: {last}")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return resp


def item_key(iid):
    return (len(iid), iid)


def scan_results(c, scan_id):
    rows = c.execute("SELECT * FROM results WHERE scan_id = %s", (scan_id,)).fetchall()
    return sorted(rows, key=lambda r: item_key(r["item_id"]))


def prev_scan(c, scan):
    return c.execute("SELECT * FROM scans WHERE server = %s AND started_at < %s ORDER BY started_at DESC LIMIT 1",
                     (scan["server"], scan["started_at"])).fetchone()


def changes(c, scan):
    """직전 점검과 비교해 판정이 바뀐 항목."""
    prev = prev_scan(c, scan)
    if not prev:
        return None, []
    get = lambda sid: {r["item_id"]: r["result"] for r in
                       c.execute("SELECT item_id, result FROM results WHERE scan_id = %s", (sid,)).fetchall()}
    return prev, diff(get(prev["id"]), get(scan["id"]))


# ---------- 화면 ----------

def status_view(row, now):
    """서버 상태 한 건을 화면용으로. 보낸 적이 없으면 None."""
    if not row:
        return None
    d = row["data"]
    return {**d, "at": row["received_at"], "online": status.is_online(row["received_at"], now),
            "ago": status.duration((now - row["received_at"]).total_seconds()),
            "up": status.duration(d["uptime"]), "services": status.sort_services(d["services"])}


@app.get("/")
def home(request: Request):
    now = datetime.now(timezone.utc)
    with db() as c:
        scans = {s["server"]: s for s in
                 c.execute("SELECT DISTINCT ON (server) * FROM scans ORDER BY server, started_at DESC").fetchall()}
        states = {r["server"]: r for r in c.execute("SELECT * FROM server_status").fetchall()}
        cards = []
        for name in sorted(scans.keys() | states.keys()):
            s = scans.get(name)
            prev, ch = changes(c, s) if s else (None, [])
            cards.append({"name": name, "scan": s, "prev": prev, "changes": ch, "cve": cve_summary(c, name),
                          "st": status_view(states.get(name), now)})
        kev = c.execute("SELECT count(DISTINCT cve) AS n FROM server_cves JOIN kev USING (cve)").fetchone()["n"]
        kev_ready = c.execute("SELECT 1 FROM feeds WHERE name = 'kev' AND ok_at IS NOT NULL").fetchone()
    services = [x for card in cards if card["st"] and card["st"]["online"] for x in card["st"]["services"]]
    # 문제 있는 서버(연결 안 됨, 응답 없는 서비스)를 숨기지 않도록 켜진 서버 → 나머지 순으로만 나눈다
    cards.sort(key=lambda x: (not (x["st"] and x["st"]["online"]), x["name"]))
    total = {"on": sum(1 for x in cards if x["st"] and x["st"]["online"]), "servers": len(cards),
             "ok": sum(x["ok"] for x in services), "services": len(services),
             "bad": sum(s["counts"]["취약"] for s in scans.values()), "scanned": len(scans),
             "kev": kev if kev_ready and any(x["cve"] for x in cards) else None}
    return templates.TemplateResponse(request, "home.html", {"cards": cards, "total": total})


@app.get("/servers/{server}")
def server_page(request: Request, server: str):
    now = datetime.now(timezone.utc)
    with db() as c:
        scans = c.execute("SELECT * FROM scans WHERE server = %s ORDER BY started_at DESC LIMIT 50", (server,)).fetchall()
        st = status_view(c.execute("SELECT * FROM server_status WHERE server = %s", (server,)).fetchone(), now)
        if not scans and not st:
            raise HTTPException(404, "기록이 없는 서버입니다")
        prev, ch = changes(c, scans[0]) if scans else (None, [])
        titles = {r["item_id"]: r["title"] for r in scan_results(c, scans[0]["id"])} if scans else {}
        cve = cve_summary(c, server)
        rows = c.execute("SELECT * FROM status_history WHERE server = %s AND at > now() - interval '25 hours' ORDER BY at",
                         (server,)).fetchall()
    return templates.TemplateResponse(request, "server.html", {
        "server": server, "scans": scans, "latest": scans[0] if scans else None, "prev": prev, "changes": ch,
        "titles": titles, "cve": cve, "st": st, "chart": status.chart(rows, now)})


@app.get("/scans/{scan_id}")
def scan_page(request: Request, scan_id: int, result: str = ""):
    with db() as c:
        scan = c.execute("SELECT * FROM scans WHERE id = %s", (scan_id,)).fetchone()
        if not scan:
            raise HTTPException(404, "없는 점검 기록입니다")
        rows = scan_results(c, scan_id)
        prev, ch = changes(c, scan)
    changed = {iid: before for iid, before, _ in ch}
    if result in RESULTS:
        rows = [r for r in rows if r["result"] == result]
    return templates.TemplateResponse(request, "scan.html", {
        "scan": scan, "rows": rows, "prev": prev, "changed": changed, "filter": result})


def feed_status(c):
    return {r["name"]: r for r in c.execute("SELECT * FROM feeds").fetchall()}


def cve_summary(c, server):
    """서버의 최근 CVE 수집 요약. 수집한 적이 없으면 None. KEV 를 아직 못 받았으면 kev 는 None(0 이 아니다)."""
    run = c.execute("SELECT * FROM cve_runs WHERE server = %s ORDER BY collected_at DESC LIMIT 1", (server,)).fetchone()
    if not run:
        return None
    n = c.execute("SELECT count(*) AS n FROM server_cves JOIN kev USING (cve) WHERE server = %s", (server,)).fetchone()["n"]
    ready = c.execute("SELECT 1 FROM feeds WHERE name = 'kev' AND ok_at IS NOT NULL").fetchone()
    return {**run, "kev": n if ready else None}


@app.get("/servers/{server}/cves")
def cves_page(request: Request, server: str, only: str = ""):
    with db() as c:
        summary = cve_summary(c, server)
        if not summary:
            raise HTTPException(404, "CVE 를 수집한 적이 없는 서버입니다")
        rows = c.execute("""SELECT s.*, k.name, k.added, k.ransomware, e.score, e.percentile
                            FROM server_cves s LEFT JOIN kev k USING (cve) LEFT JOIN epss e USING (cve)
                            WHERE server = %s""", (server,)).fetchall()
        runs = c.execute("SELECT * FROM cve_runs WHERE server = %s ORDER BY collected_at DESC LIMIT 30", (server,)).fetchall()
        status = feed_status(c)
    packages = by_package(rows)
    # 먼저 볼 순서: 실제 악용됨 → 악용 확률 높은 순 → 심각도
    rows.sort(key=lambda r: (r["added"] is None, -(r["score"] or 0), SEVERITIES.index(r["severity"]), r["cve"]))
    if only == "kev":
        rows = [r for r in rows if r["added"]]
    elif only in SEVERITIES:
        rows = [r for r in rows if r["severity"] == only]
    return templates.TemplateResponse(request, "cves.html", {
        "server": server, "summary": summary, "rows": rows[:200], "matched": len(rows), "only": only,
        "packages": packages[:15], "package_total": len(packages), "runs": runs, "feeds": status})


@app.get("/trends")
def trends_page(request: Request, vendor: str = ""):
    today = date.today()
    with db() as c:
        status = feed_status(c)
        month_counts = {(int(r["y"]), int(r["m"])): r["n"] for r in c.execute(
            "SELECT extract(year FROM added) AS y, extract(month FROM added) AS m, count(*) AS n FROM kev "
            "GROUP BY 1, 2").fetchall()}
        last30 = c.execute("SELECT count(*) AS n, count(*) FILTER (WHERE ransomware) AS r FROM kev WHERE added > %s",
                           (today - timedelta(days=30),)).fetchone()
        vendors = c.execute("SELECT vendor, count(*) AS n FROM kev WHERE added > %s GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
                            (today - timedelta(days=90),)).fetchall()
        mine = {}
        for r in c.execute("SELECT s.cve, s.server FROM server_cves s JOIN kev USING (cve) ORDER BY 1, 2").fetchall():
            mine.setdefault(r["cve"], []).append(r["server"])
        where, args = ("WHERE k.vendor = %s", (vendor,)) if vendor else ("", ())
        rows = c.execute(f"SELECT k.*, e.score FROM kev k LEFT JOIN epss e USING (cve) {where} "
                         "ORDER BY added DESC, cve DESC LIMIT 50", args).fetchall()
        affected = c.execute("SELECT k.*, e.score FROM kev k LEFT JOIN epss e USING (cve) WHERE k.cve = ANY(%s) "
                             "ORDER BY added DESC, cve DESC", (list(mine),)).fetchall()
        rise = c.execute("""SELECT r.*, k.name, ARRAY(SELECT server FROM server_cves s WHERE s.cve = r.cve ORDER BY 1) AS servers
                            FROM epss_risers r LEFT JOIN kev k USING (cve) ORDER BY after - before DESC""").fetchall()
    months = monthly(month_counts, today)
    return templates.TemplateResponse(request, "trends.html", {
        "feeds": status, "months": months, "top": max([m["n"] for m in months] + [1]), "last30": last30,
        "vendors": vendors, "vendor": vendor, "rows": rows, "mine": mine, "affected": affected, "rise": rise})


# ---------- API ----------

def check_token(request: Request, status_of=None):
    """status_of 를 주면 API_TOKEN 대신 그 서버의 상태 전용 토큰만 받는다."""
    want = os.environ.get("API_TOKEN", "")
    got = request.headers.get("authorization", "")
    if len(want) < 32:
        raise HTTPException(503, "서버에 API_TOKEN 이 설정되지 않았습니다")
    if status_of is not None:
        want = status.status_token(want, status_of)
    if not hmac.compare_digest(got.encode(), f"Bearer {want}".encode()):
        raise HTTPException(401, "토큰이 없거나 틀립니다")


async def upload_body(request: Request, server: str, status_only=False):
    """올리기 공통 검사(토큰, 서버 이름, 크기) 후 JSON 을 돌려준다."""
    check_token(request, server if status_only else None)
    if not server or len(server) > 64 or not set(server) <= SERVER_NAME_OK:
        raise HTTPException(400, "server 이름은 영문·숫자·-_. 64자 이하")
    try:
        if int(request.headers.get("content-length", "0")) > MAX_BODY:
            raise HTTPException(413, "본문이 너무 큽니다")
    except ValueError:
        raise HTTPException(400, "content-length 가 잘못됐습니다")
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "본문이 너무 큽니다")
    try:
        return json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(400, "UTF-8 JSON 이 아닙니다")


@app.post("/api/cves")
async def upload_cves(request: Request, server: str):
    """서버에 아직 적용되지 않은 보안 패치의 CVE 목록. 최신 목록만 상세를 보관하고, 개수는 이력으로 남긴다."""
    try:
        at, rows, counts = parse_upload(await upload_body(request, server))
    except BadCve as e:
        raise HTTPException(400, str(e))
    with db() as c:
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (server,))
        new = c.execute("INSERT INTO cve_runs (server, collected_at, total, counts) VALUES (%s, %s, %s, %s) "
                        "ON CONFLICT DO NOTHING RETURNING server", (server, at, len(rows), Jsonb(counts))).fetchone()
        latest = c.execute("SELECT max(collected_at) AS t FROM cve_runs WHERE server = %s", (server,)).fetchone()["t"]
        if new and latest == at:
            c.execute("DELETE FROM server_cves WHERE server = %s", (server,))
            with c.cursor() as cur:
                cur.executemany("INSERT INTO server_cves (server, cve, severity, packages) VALUES (%s, %s, %s, %s)",
                                [(server, r["cve"], r["severity"], Jsonb(r["packages"])) for r in rows])
    return JSONResponse({"created": bool(new), "total": len(rows), "counts": counts}, status_code=201 if new else 200)


@app.post("/api/scans")
async def upload_scan(request: Request, server: str):
    try:
        scan, rows = parse_scan(await upload_body(request, server))
    except BadScan as e:
        raise HTTPException(400, str(e))

    with db() as c:
        row = c.execute(
            """INSERT INTO scans (server, host, os, tool_version, started_at, finished_at, total, counts)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (server, started_at) DO NOTHING RETURNING id""",
            (server, scan["host"], scan["os"], scan["tool_version"], scan["started_at"], scan["finished_at"],
             scan["total"], Jsonb(scan["counts"]))).fetchone()
        if row is None:
            old = c.execute("SELECT id FROM scans WHERE server = %s AND started_at = %s",
                            (server, scan["started_at"])).fetchone()
            return JSONResponse({"id": old["id"], "created": False, "note": "이미 올린 점검 결과입니다"})
        with c.cursor() as cur:
            cur.executemany(
                """INSERT INTO results (scan_id, item_id, title, category, severity, result, reason, fixable, evidence)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                [(row["id"], r["item_id"], r["title"], r["category"], r["severity"], r["result"], r["reason"],
                  r["fixable"], Jsonb(r["evidence"])) for r in rows])
    return JSONResponse({"id": row["id"], "created": True, "counts": scan["counts"]}, status_code=201)


@app.post("/api/status")
async def upload_status(request: Request, server: str):
    """서버가 1분마다 보내는 상태. 시각은 서버가 아니라 여기서 받은 때를 쓴다."""
    try:
        d = status.parse_status(await upload_body(request, server, status_only=True))
    except status.BadStatus as e:
        raise HTTPException(400, str(e))
    with db() as c:
        c.execute("INSERT INTO server_status (server, received_at, data) VALUES (%s, now(), %s) "
                  "ON CONFLICT (server) DO UPDATE SET received_at = now(), data = EXCLUDED.data", (server, Jsonb(d)))
        c.execute("INSERT INTO status_history (server, at, cpu, mem) VALUES (%s, now(), %s, %s) ON CONFLICT DO NOTHING",
                  (server, d["cpu"], d["mem"]))
        c.execute("DELETE FROM status_history WHERE server = %s AND at < now() - interval '2 days'", (server,))
    return {"ok": True}


@app.get("/api/servers")
def api_servers():
    with db() as c:
        rows = c.execute("SELECT DISTINCT ON (server) server, id, started_at, total, counts "
                         "FROM scans ORDER BY server, started_at DESC").fetchall()
    return [{**r, "started_at": r["started_at"].isoformat()} for r in rows]


@app.get("/healthz")
def healthz():
    try:
        with db() as c:
            c.execute("SELECT 1")
    except psycopg.Error:
        return PlainTextResponse("db down\n", status_code=503)
    return PlainTextResponse("ok\n")
