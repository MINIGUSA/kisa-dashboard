"""점검 결과(JSON)를 대시보드에 올린다. 파이썬 기본 기능만 쓴다.

  python tools/push_scan.py lab2 scan.json                 파일을 올린다
  python tools/push_scan.py lab2 --run                     점검을 지금 실행해서 올린다 (kisa_ops.py scan --json)

주소와 토큰은 환경 변수 또는 이 프로젝트의 .env 에서 읽는다: KISA_DASH_URL, API_TOKEN
"""
import argparse, json, os, subprocess, sys, urllib.error, urllib.parse, urllib.request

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


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("server", help="서버 이름 (예: lab2)")
    ap.add_argument("file", nargs="?", help="scan --json 결과 파일")
    ap.add_argument("--run", action="store_true", help="지금 점검을 실행해서 올린다")
    ap.add_argument("--repo", default=env("KISA_REPO", os.path.dirname(HERE)), help="점검 도구 폴더 (기본: 이 프로젝트의 위 폴더)")
    a = ap.parse_args()

    url, token = env("KISA_DASH_URL"), env("API_TOKEN")
    if not url or not token:
        sys.exit("KISA_DASH_URL 과 API_TOKEN 이 필요합니다 (.env 또는 환경 변수)")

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

    body = json.dumps(read_json(raw), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url.rstrip("/") + "/api/scans?" + urllib.parse.urlencode({"server": a.server}), data=body, method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        sys.exit(f"올리기 실패 {e.code}: {e.read().decode('utf-8', 'replace')[:300]}")
    except urllib.error.URLError as e:
        sys.exit(f"대시보드에 접속하지 못했습니다: {e.reason}")
    print(("올림" if out.get("created") else "이미 있음") + f": 점검 #{out['id']}  {url.rstrip('/')}/scans/{out['id']}")


if __name__ == "__main__":
    main()
