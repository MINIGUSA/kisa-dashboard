"""점검 결과(JSON)를 대시보드에 올린다. 파이썬 기본 기능만 쓴다.

  python tools/push_scan.py lab2 scan.json                 파일을 올린다
  python tools/push_scan.py lab2 --run                     점검을 지금 실행해서 올리고, 패치 안 된 CVE 목록도 올린다
  python tools/push_scan.py lab2 --cve                     CVE 목록만 올린다 (Rocky·RHEL 계열, 서버를 바꾸지 않음)

주소와 토큰은 환경 변수 또는 이 프로젝트의 .env 에서 읽는다: KISA_DASH_URL, API_TOKEN
"""
import argparse, csv, json, os, re, subprocess, sys, urllib.error, urllib.parse, urllib.request
from datetime import datetime

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def env(name, default=None):
    if os.environ.get(name):
        return os.environ[name]
    p = os.path.join(HERE, ".env")
    if os.path.exists(p):
        for line in open(p, encoding="utf-8"):
            k, _, v = line.strip().partition("=")
            if k == name and v:
                return v
    return default


def read_json(raw):
    for enc in ("utf-8-sig", "utf-16"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        sys.exit("JSON 을 읽지 못했습니다(인코딩)")
    return json.loads(text[text.index("{"):])


SEVERITIES = ["Critical", "Important", "Moderate", "Low", "Unknown"]
DONE = "__CVE_LIST_DONE__"


def parse_dnf(text):
    """dnf updateinfo 출력 → CVE 목록. 끝 표시가 없으면(중간에 끊김·실패) 오류. 빈 출력을 '취약점 없음'으로 읽지 않는다."""
    if DONE not in text.splitlines():
        raise ValueError("dnf 가 끝까지 실행되지 않았습니다")
    out = {}
    for line in text.splitlines():
        m = re.match(r"(CVE-\d{4}-\d{4,})\s+(\S+)\s+(\S+)$", line.strip())
        if not m:
            continue
        sev = m.group(2).split("/")[0]
        sev = sev if sev in SEVERITIES else "Unknown"
        c = out.setdefault(m.group(1), {"id": m.group(1), "severity": sev, "packages": []})
        if SEVERITIES.index(sev) < SEVERITIES.index(c["severity"]):
            c["severity"] = sev
        name = m.group(3).rsplit("-", 2)[0]          # 이름-버전-릴리스.아키텍처 → 이름
        if name not in c["packages"]:
            c["packages"].append(name)
    return sorted(out.values(), key=lambda c: c["id"])


def ssh_base(port="22"):
    return [r"C:\Windows\System32\OpenSSH\ssh.exe" if os.name == "nt" else "ssh",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p", port]


def ssh_command(server, repo):
    """점검 도구의 ops/servers.csv 로 (ssh 명령, sudo 앞부분)을 만든다."""
    with open(os.path.join(repo, "ops", "servers.csv"), encoding="utf-8-sig", newline="") as f:
        s = next((r for r in csv.DictReader(f) if r["name"] == server), None)
    if not s:
        raise ValueError(f"ops/servers.csv 에 {server} 가 없습니다")
    cmd = ssh_base(s.get("port") or "22")
    if s.get("key"):
        cmd += ["-i", s["key"]]
    return cmd + [f"{s['user']}@{s['host']}"], "sudo -n " if s.get("sudo") == "nopasswd" else ""


def collect_cves(server, repo):
    """서버에서 아직 설치하지 않은 보안 패치의 CVE 를 읽는다."""
    cmd, sudo = ssh_command(server, repo)
    cmd += ["command -v dnf >/dev/null || { echo 'dnf 가 없는 서버입니다' >&2; exit 3; }; "
            f"LC_ALL=C {sudo}dnf -q updateinfo list --security --with-cve && echo {DONE}"]
    r = subprocess.run(cmd, capture_output=True, timeout=180, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise ValueError(r.stderr.decode("utf-8", "replace").strip()[-300:] or f"종료 코드 {r.returncode}")
    return parse_dnf(r.stdout.decode("utf-8", "replace"))


def post(url, token, path, server, doc):
    req = urllib.request.Request(
        url.rstrip("/") + path + "?" + urllib.parse.urlencode({"server": server}),
        data=json.dumps(doc, ensure_ascii=False).encode("utf-8"), method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        sys.exit(f"올리기 실패 {e.code}: {e.read().decode('utf-8', 'replace')[:300]}")
    except urllib.error.URLError as e:
        sys.exit(f"대시보드에 접속하지 못했습니다: {e.reason}")


def push_cves(url, token, server, repo):
    try:
        cves = collect_cves(server, repo)
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        sys.exit(f"CVE 수집 실패 (올리지 않음): {e}")
    out = post(url, token, "/api/cves", server,
               {"collected_at": datetime.now().astimezone().isoformat(timespec="seconds"), "cves": cves})
    print(f"올림: 패치 안 된 CVE {out['total']}건  {url.rstrip('/')}/servers/{server}/cves")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("server", help="서버 이름 (예: lab2)")
    ap.add_argument("file", nargs="?", help="scan --json 결과 파일")
    ap.add_argument("--run", action="store_true", help="지금 점검을 실행해서 올린다")
    ap.add_argument("--cve", action="store_true", help="패치 안 된 CVE 목록만 올린다")
    ap.add_argument("--repo", default=env("KISA_REPO", os.path.dirname(HERE)), help="점검 도구 폴더 (기본: 이 프로젝트의 위 폴더)")
    a = ap.parse_args()

    url, token = env("KISA_DASH_URL"), env("API_TOKEN")
    if not url or not token:
        sys.exit("KISA_DASH_URL 과 API_TOKEN 이 필요합니다 (.env 또는 환경 변수)")

    if a.cve:
        return push_cves(url, token, a.server, a.repo)
    if a.run:
        r = subprocess.run([sys.executable, "-X", "utf8", "-B", os.path.join(a.repo, "ops", "kisa_ops.py"),
                            "scan", "-s", a.server, "--json"], capture_output=True)
        if r.returncode not in (0, 1) or not r.stdout.strip():      # 1 = 취약 있음(정상 종료)
            sys.exit("점검 실패:\n" + r.stderr.decode("utf-8", "replace")[-800:])
        raw = r.stdout
    elif a.file:
        raw = open(a.file, "rb").read()
    else:
        ap.error("파일을 주거나 --run 을 쓰세요")

    out = post(url, token, "/api/scans", a.server, read_json(raw))
    print(("올림" if out.get("created") else "이미 있음") + f": 점검 #{out['id']}  {url.rstrip('/')}/scans/{out['id']}")
    if a.run:
        push_cves(url, token, a.server, a.repo)


if __name__ == "__main__":
    main()
