"""점검 결과 JSON(kisa scan --json) → DB 에 넣을 값. DB·웹과 무관한 순수 함수라 단독으로 테스트한다."""
from datetime import datetime

RESULTS = ("양호", "취약", "수동확인", "해당없음", "오류")
MAX_ITEMS = 500
MAX_TEXT = 20000


class BadScan(ValueError):
    pass


def _text(v, limit=MAX_TEXT):
    return "" if v is None else str(v)[:limit]


def _time(v, name):
    try:
        t = datetime.fromisoformat(str(v))
    except ValueError:
        raise BadScan(f"{name} 시각 형식이 잘못됐습니다: {v!r}")
    if t.tzinfo is None:
        raise BadScan(f"{name} 에 시간대가 없습니다: {v!r}")
    return t


def parse_scan(doc):
    """검증하고 (scan dict, [result dict]) 를 돌려준다. 형식이 틀리면 BadScan."""
    if not isinstance(doc, dict):
        raise BadScan("JSON 객체가 아닙니다")
    if doc.get("tool") != "kisa-unix":
        raise BadScan("kisa-unix 점검 결과가 아닙니다 (tool 필드)")
    items = doc.get("items")
    if not isinstance(items, list) or not items:
        raise BadScan("items 가 비어 있습니다")
    if len(items) > MAX_ITEMS:
        raise BadScan("items 가 너무 많습니다")

    rows, seen = [], set()
    counts = dict.fromkeys(RESULTS, 0)
    for it in items:
        if not isinstance(it, dict):
            raise BadScan("items 안에 객체가 아닌 값이 있습니다")
        iid, res = _text(it.get("id"), 20), it.get("result")
        if not iid or iid in seen:
            raise BadScan(f"항목 id 가 없거나 중복입니다: {iid!r}")
        if res not in RESULTS:
            raise BadScan(f"{iid}: 알 수 없는 판정 {res!r}")
        seen.add(iid)
        counts[res] += 1
        ev = it.get("evidence")
        rows.append({
            "item_id": iid,
            "title": _text(it.get("title"), 300),
            "category": _text(it.get("category"), 100),
            "severity": _text(it.get("severity"), 10),
            "result": res,
            "reason": _text(it.get("reason")),
            "fixable": bool(it.get("fixable")),
            "evidence": ev if isinstance(ev, list) else [],
        })

    scan = {
        "host": _text(doc.get("host"), 200),
        "os": _text(doc.get("os"), 200),
        "tool_version": _text(doc.get("version"), 50),
        "started_at": _time(doc.get("started_at"), "started_at"),
        "finished_at": _time(doc.get("finished_at"), "finished_at"),
        "total": len(rows),
        "counts": counts,
    }
    return scan, rows


def diff(prev, cur):
    """{item_id: result} 두 개를 비교해 바뀐 항목 [(id, 이전, 현재)] 를 돌려준다."""
    out = []
    for iid in sorted(cur, key=lambda s: (len(s), s)):
        if prev.get(iid) != cur[iid]:
            out.append((iid, prev.get(iid), cur[iid]))
    return out
