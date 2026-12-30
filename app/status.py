"""서버 상태(CPU·메모리·디스크·서비스) 검증과 화면용 계산. DB 와 무관한 순수 함수."""
import hashlib
import hmac
import math
import re
from datetime import timedelta

KINDS = {"web": "웹", "db": "DB", "k8s": "쿠버네티스", "container": "컨테이너", "ssh": "SSH", "other": "기타"}   # 화면 순서
OFFLINE_AFTER = timedelta(minutes=3)
MAX_SERVICES = 60
STEP = 600                          # 그래프 한 칸(초)
STEPS = 24 * 3600 // STEP
NAME = re.compile(r"[A-Za-z0-9._-]{0,60}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS server_status (
    server      TEXT PRIMARY KEY,
    received_at TIMESTAMPTZ NOT NULL,
    data        JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS status_history (
    server TEXT NOT NULL,
    at     TIMESTAMPTZ NOT NULL,
    cpu    REAL NOT NULL,
    mem    REAL NOT NULL,
    PRIMARY KEY (server, at)
);
"""


class BadStatus(ValueError):
    pass


def status_token(api_token, server):
    """서버마다 다른 상태 전용 토큰. API_TOKEN 에서 계산하지만 거꾸로 API_TOKEN 을 알아낼 수는 없다."""
    return hmac.new(api_token.encode(), f"status:{server}".encode(), hashlib.sha256).hexdigest()


def number(d, key, top, whole=False):
    v = d.get(key)
    if isinstance(v, bool) or not isinstance(v, int if whole else (int, float)) or not math.isfinite(v) or not 0 <= v <= top:
        raise BadStatus(f"{key} 값이 잘못됐습니다")
    return v if whole else round(float(v), 1)


def text(d, key, pattern):
    v = d.get(key)
    if not isinstance(v, str) or not re.fullmatch(pattern, v):
        raise BadStatus(f"{key} 값이 잘못됐습니다")
    return v


def parse_status(d):
    if not isinstance(d, dict):
        raise BadStatus("상태 형식이 아닙니다")
    out = {"os": text(d, "os", r"[^\x00-\x1f]{1,100}"), "disk_mount": text(d, "disk_mount", r"/[^\x00-\x1f]{0,99}")}
    out.update({k: number(d, k, 100) for k in ("cpu", "mem", "disk")})
    out.update({k: number(d, k, 10**10, whole=True) for k in ("uptime", "cores", "mem_total_mb", "disk_total_gb")})
    services = d.get("services")
    if not isinstance(services, list) or len(services) > MAX_SERVICES:
        raise BadStatus("services 가 목록이 아니거나 너무 많습니다")
    out["services"] = []
    for s in services:
        if not isinstance(s, dict) or not isinstance(s.get("kind"), str) or s["kind"] not in KINDS or not isinstance(s.get("ok"), bool):
            raise BadStatus("서비스 형식이 잘못됐습니다")
        port = s.get("port")
        if port is not None and (number(s, "port", 65535, whole=True) == 0):
            raise BadStatus("port 값이 잘못됐습니다")
        out["services"].append({"kind": s["kind"], "name": text(s, "name", NAME), "port": port, "ok": s["ok"]})
    return out


def is_online(received_at, now):
    return now - received_at <= OFFLINE_AFTER


def duration(seconds):
    s = max(0, int(seconds))
    for size, unit in ((86400, "일"), (3600, "시간"), (60, "분")):
        if s >= size:
            return f"{s // size}{unit}"
    return f"{s}초"


def sort_services(services):
    """문제 있는 것 먼저, 그다음 종류 순."""
    order = list(KINDS)
    return sorted(services, key=lambda s: (s["ok"], order.index(s["kind"]), s["port"] or 0, s["name"]))


def chart(rows, now):
    """최근 24시간을 10분 평균으로 묶는다. 한 시간에 6칸, x 는 칸 번호(0~143). 빈 칸이 있으면 선을 끊는다."""
    start = now - timedelta(seconds=STEP * STEPS)
    cells = {}
    for r in rows:
        x = int((r["at"] - start).total_seconds() // STEP)
        if 0 <= x < STEPS:
            cells.setdefault(x, []).append(r)
    points = [{"x": x, "at": start + timedelta(seconds=STEP * x),
               **{k: round(sum(r[k] for r in rs) / len(rs), 1) for k in ("cpu", "mem")}} for x, rs in sorted(cells.items())]
    groups = []
    for p in points:
        if not groups or p["x"] != groups[-1][-1]["x"] + 1:
            groups.append([])
        groups[-1].append(p)
    lines = {k: [[(p["x"], p[k]) for p in g] for g in groups] for k in ("cpu", "mem")}
    ticks = [{"x": i * 36, "at": start + timedelta(hours=6 * i)} for i in range(5)]
    return {"points": points, "lines": lines, "ticks": ticks}
