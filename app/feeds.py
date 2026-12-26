"""공개 취약점 데이터(KEV, EPSS)를 주기적으로 받아 DB 에 넣는다.

서버의 CVE 목록을 외부에 보내지 않는다. 조회 API 에 우리 CVE 를 물어보면 "어떤 취약점이 남아 있는지"가
밖으로 드러나므로, 전체 목록을 받아 DB 안에서 대조한다.
"""
import gzip
import io
import logging
import os
import threading
import urllib.request
from datetime import timedelta

from .cve import parse_epss, parse_kev, risers

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{}.csv.gz"
MAX_BYTES = 100 * 1024 * 1024
log = logging.getLogger("uvicorn.error")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve_runs (
    server       TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    total        INT NOT NULL,
    counts       JSONB NOT NULL,
    PRIMARY KEY (server, collected_at)
);
CREATE TABLE IF NOT EXISTS server_cves (
    server   TEXT NOT NULL,
    cve      TEXT NOT NULL,
    severity TEXT NOT NULL,
    packages JSONB NOT NULL,
    PRIMARY KEY (server, cve)
);
CREATE TABLE IF NOT EXISTS kev (
    cve         TEXT PRIMARY KEY,
    vendor      TEXT NOT NULL,
    product     TEXT NOT NULL,
    name        TEXT NOT NULL,
    added       DATE NOT NULL,
    ransomware  BOOLEAN NOT NULL,
    description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS epss (
    cve        TEXT PRIMARY KEY,
    score      REAL NOT NULL,
    percentile REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS epss_risers (
    cve    TEXT PRIMARY KEY,
    before REAL NOT NULL,
    after  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS feeds (
    name     TEXT PRIMARY KEY,
    tried_at TIMESTAMPTZ NOT NULL,
    ok_at    TIMESTAMPTZ,
    note     TEXT NOT NULL DEFAULT '',
    error    TEXT NOT NULL DEFAULT ''
);
"""


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "cve-feed/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("받은 파일이 너무 큽니다")
    return raw


def fetch_epss(day):
    with gzip.open(io.BytesIO(fetch(EPSS_URL.format(day)))) as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("압축을 푼 파일이 너무 큽니다")
    return parse_epss(raw.decode("utf-8"))


def store_kev(c, rows):
    c.execute("TRUNCATE kev")
    with c.cursor() as cur:
        cur.executemany("INSERT INTO kev (cve, vendor, product, name, added, ransomware, description) VALUES "
                        "(%(cve)s, %(vendor)s, %(product)s, %(name)s, %(added)s, %(ransomware)s, %(description)s)", rows)


def store_epss(c, scores, rise):
    c.execute("TRUNCATE epss, epss_risers")
    with c.cursor() as cur:
        with cur.copy("COPY epss (cve, score, percentile) FROM STDIN") as cp:
            for cve, (s, p) in scores.items():
                cp.write_row((cve, s, p))
        cur.executemany("INSERT INTO epss_risers (cve, before, after) VALUES (%s, %s, %s)", rise)


def mark(c, name, note="", error=""):
    c.execute("""INSERT INTO feeds (name, tried_at, ok_at, note, error)
                 VALUES (%(n)s, now(), CASE WHEN %(e)s = '' THEN now() END, %(t)s, %(e)s)
                 ON CONFLICT (name) DO UPDATE SET tried_at = now(), error = %(e)s,
                   ok_at = CASE WHEN %(e)s = '' THEN now() ELSE feeds.ok_at END,
                   note  = CASE WHEN %(e)s = '' THEN %(t)s ELSE feeds.note END""",
              {"n": name, "t": note, "e": error})


def update_kev(db):
    rows = parse_kev(fetch(KEV_URL))
    with db() as c:
        store_kev(c, rows)
        mark(c, "kev", f"{len(rows)}건")


def update_epss(db):
    model, day, new = fetch_epss("current")
    note = f"{day} 기준 {len(new)}건"
    rise = []
    try:
        old_model, old_day, old = fetch_epss(day - timedelta(days=7))
        if old_model == model:
            rise = risers(old, new)
            note += f", {old_day} 와 비교"
        else:       # 계산 모델이 바뀌면 점수가 한꺼번에 움직여 비교가 의미 없다
            note += ", 계산 모델이 바뀌어 상승 비교는 생략"
    except (OSError, ValueError) as e:
        note += f", 7일 전 자료를 받지 못해 상승 비교는 생략({type(e).__name__})"
    with db() as c:
        store_epss(c, new, rise)
        mark(c, "epss", note)


def due(db, name):
    """마지막 성공 후 12시간이 지났으면 갱신. 실패했으면 30분 뒤 다시."""
    with db() as c:
        r = c.execute("""SELECT 1 FROM feeds WHERE name = %s AND
                         (ok_at > now() - interval '12 hours' OR tried_at > now() - interval '30 minutes')""",
                      (name,)).fetchone()
    return r is None


def loop(db, stop):
    while not stop.is_set():
        for name, fn in (("kev", update_kev), ("epss", update_epss)):
            try:
                if due(db, name):
                    fn(db)
                    log.info("취약점 데이터 갱신: %s", name)
            except Exception as e:      # 데이터를 못 받아도 대시보드는 계속 돈다. 화면에 실패를 표시한다
                log.warning("취약점 데이터 갱신 실패: %s: %s", name, e)
                try:
                    with db() as c:
                        mark(c, name, error=f"{type(e).__name__}: {e}"[:300])
                except Exception:
                    pass
        stop.wait(600)


def start(db):
    stop = threading.Event()
    if os.environ.get("FEED_UPDATE", "on") != "off":
        threading.Thread(target=loop, args=(db, stop), daemon=True, name="feeds").start()
    return stop
