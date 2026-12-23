"""KISA 점검 결과 대시보드 — 점검 결과(JSON)를 받아 저장하고 서버별 현황·변화를 보여 준다."""
import hmac
import json
import os
import time
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .ingest import RESULTS, BadScan, diff, parse_scan

HERE = Path(__file__).parent
VERSION = os.environ.get("APP_VERSION", "dev")
MAX_BODY = 5 * 1024 * 1024
SERVER_NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")


@asynccontextmanager
async def lifespan(_app):
    init_db()          # 시작할 때 한 번: 테이블 준비
    yield


app = FastAPI(title="KISA Dashboard", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(RESULTS=RESULTS, VERSION=VERSION)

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

@app.get("/")
def home(request: Request):
    with db() as c:
        latest = c.execute("SELECT DISTINCT ON (server) * FROM scans ORDER BY server, started_at DESC").fetchall()
        cards = []
        for s in latest:
            prev, ch = changes(c, s)
            n = c.execute("SELECT count(*) AS n FROM scans WHERE server = %s", (s["server"],)).fetchone()["n"]
            cards.append({"scan": s, "prev": prev, "changes": ch, "scans": n})
    return templates.TemplateResponse(request, "home.html", {"cards": cards})


@app.get("/servers/{server}")
def server_page(request: Request, server: str):
    with db() as c:
        scans = c.execute("SELECT * FROM scans WHERE server = %s ORDER BY started_at DESC LIMIT 50", (server,)).fetchall()
        if not scans:
            raise HTTPException(404, "점검 기록이 없는 서버입니다")
        prev, ch = changes(c, scans[0])
        titles = {r["item_id"]: r["title"] for r in scan_results(c, scans[0]["id"])}
    return templates.TemplateResponse(request, "server.html", {
        "server": server, "scans": scans, "latest": scans[0], "prev": prev, "changes": ch, "titles": titles})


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


# ---------- API ----------

def check_token(request: Request):
    want = os.environ.get("API_TOKEN", "")
    got = request.headers.get("authorization", "")
    if len(want) < 32:
        raise HTTPException(503, "서버에 API_TOKEN 이 설정되지 않았습니다")
    if not hmac.compare_digest(got.encode(), f"Bearer {want}".encode()):
        raise HTTPException(401, "토큰이 없거나 틀립니다")


@app.post("/api/scans")
async def upload_scan(request: Request, server: str):
    check_token(request)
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
        scan, rows = parse_scan(json.loads(body.decode("utf-8-sig")))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(400, "UTF-8 JSON 이 아닙니다")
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
