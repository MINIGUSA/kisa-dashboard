"""CVE 데이터 검증·변환. DB·네트워크와 무관한 순수 함수.

용어
  KEV   CISA 가 "실제 공격에 쓰였다"고 확인해 공개하는 취약점 목록
  EPSS  FIRST 가 매일 계산하는 "앞으로 30일 안에 악용될 확률" (0~1)
"""
import csv
import io
import json
import re
from collections import Counter
from datetime import date, datetime

SEVERITIES = ["Critical", "Important", "Moderate", "Low", "Unknown"]
CVE_OK = re.compile(r"CVE-\d{4}-\d{4,}")
PKG_OK = re.compile(r"[A-Za-z0-9._+\-]{1,128}")
MAX_CVES = 20000


class BadCve(ValueError):
    pass


def parse_upload(doc):
    """올라온 서버 CVE 목록 검증 → (수집 시각, 행 목록, 심각도별 개수)"""
    if not isinstance(doc, dict) or not isinstance(doc.get("cves"), list):
        raise BadCve("cves 목록이 필요합니다")
    try:
        at = datetime.fromisoformat(doc.get("collected_at"))
    except (TypeError, ValueError):
        raise BadCve("collected_at 이 날짜 형식이 아닙니다")
    if at.utcoffset() is None:
        raise BadCve("collected_at 에 시간대가 필요합니다")
    if len(doc["cves"]) > MAX_CVES:
        raise BadCve("CVE 가 너무 많습니다")
    rows, seen = [], set()
    for c in doc["cves"]:
        if not isinstance(c, dict) or not CVE_OK.fullmatch(str(c.get("id"))):
            raise BadCve("CVE 번호 형식이 틀렸습니다")
        if c["id"] in seen:
            raise BadCve(f"{c['id']} 이 두 번 있습니다")
        seen.add(c["id"])
        if c.get("severity") not in SEVERITIES:
            raise BadCve(f"{c['id']}: 심각도 값이 틀렸습니다")
        pkgs = c.get("packages")
        if not isinstance(pkgs, list) or not all(isinstance(p, str) and PKG_OK.fullmatch(p) for p in pkgs):
            raise BadCve(f"{c['id']}: 패키지 이름이 틀렸습니다")
        rows.append({"cve": c["id"], "severity": c["severity"], "packages": sorted(set(pkgs))})
    n = Counter(r["severity"] for r in rows)
    return at, rows, {s: n[s] for s in SEVERITIES}


def parse_kev(raw):
    """CISA KEV JSON → 행 목록. 비어 있으면 오류로 본다(빈 목록을 '악용 없음'으로 읽지 않기 위해)."""
    out = {}
    for v in json.loads(raw)["vulnerabilities"]:
        if not CVE_OK.fullmatch(v["cveID"]):
            continue
        out[v["cveID"]] = {
            "cve": v["cveID"], "vendor": v["vendorProject"].strip(), "product": v["product"].strip(),
            "name": v["vulnerabilityName"].strip(), "added": date.fromisoformat(v["dateAdded"]),
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            "description": v.get("shortDescription", "").strip()}
    if not out:
        raise BadCve("KEV 목록이 비어 있습니다")
    return list(out.values())


def parse_epss(text):
    """EPSS CSV → (모델 버전, 기준일, {CVE: (확률, 백분위)})"""
    f = io.StringIO(text)
    m = re.match(r"#model_version:([^,]+),score_date:(\d{4}-\d\d-\d\d)", f.readline())
    if not m:
        raise BadCve("EPSS 머리말이 예상과 다릅니다")
    scores = {}
    for r in csv.DictReader(f):
        if CVE_OK.fullmatch(r["cve"]):
            scores[r["cve"]] = (float(r["epss"]), float(r["percentile"]))
    if not scores:
        raise BadCve("EPSS 목록이 비어 있습니다")
    return m.group(1), date.fromisoformat(m.group(2)), scores


def risers(old, new, limit=20):
    """두 시점의 EPSS 를 비교해 확률이 가장 많이 오른 CVE. [(cve, 이전, 현재)]"""
    up = [(c, old[c][0], s[0]) for c, s in new.items() if c in old and s[0] > old[c][0]]
    return sorted(up, key=lambda x: (x[1] - x[2], x[0]))[:limit]


def monthly(counts, today, months=12):
    """{(년, 월): 개수} → 최근 months 개월을 빈 달까지 채운 목록"""
    out = []
    y, m = today.year, today.month
    for _ in range(months):
        out.append({"label": f"{y}-{m:02d}", "n": counts.get((y, m), 0)})
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    return out[::-1]


def by_package(rows):
    """CVE 행 → 패키지별 묶음. CVE 가 완전히 같은 패키지(kernel, kernel-core …)는 한 줄로 합친다.
    급한 것 먼저: 실제 악용 수 → 최고 EPSS → CVE 수"""
    cves = {}
    for r in rows:
        for p in r["packages"]:
            cves.setdefault(p, {})[r["cve"]] = r
    g = {}
    for p in sorted(cves, key=lambda p: (len(p), p)):
        g.setdefault(frozenset(cves[p]), []).append(p)
    out = [{"packages": names, "n": len(ids), "kev": sum(bool(cves[names[0]][i]["added"]) for i in ids),
            "epss": max(cves[names[0]][i]["score"] or 0.0 for i in ids)} for ids, names in g.items()]
    return sorted(out, key=lambda x: (-x["kev"], -x["epss"], -x["n"], x["packages"]))
