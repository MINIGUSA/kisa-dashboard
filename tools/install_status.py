"""서버에 상태 전송(agent/)을 설치하거나 지운다. 파이썬 기본 기능만 쓴다.

  python tools/install_status.py lab3                설치 또는 갱신
  python tools/install_status.py lab3 --url http://127.0.0.1:8081     그 서버에서 보이는 대시보드 주소가 다를 때
  python tools/install_status.py web1 --ssh 계정@주소    ops/servers.csv 에 없는 서버 (키 로그인, 비밀번호 없는 sudo)
  python tools/install_status.py lab3 --remove       지우기

서버에 생기는 것: /usr/local/bin/kisa-status, /etc/kisa-status.conf(root 만 읽음), systemd 서비스·타이머, /var/lib/kisa-status
접속 정보는 점검 도구의 ops/servers.csv, 대시보드 주소와 토큰은 .env 에서 읽는다. API_TOKEN 은 서버로 보내지 않는다.
"""
import argparse, os, re, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from app.status import status_token
from tools.push_scan import env, ssh_command, ssh_base

FILES = {"kisa-status.sh": ("/usr/local/bin/kisa-status", "755"),
         "kisa-status.service": ("/etc/systemd/system/kisa-status.service", "644"),
         "kisa-status.timer": ("/etc/systemd/system/kisa-status.timer", "644")}
REMOVE = """set -u
systemctl disable --now kisa-status.timer 2>/dev/null
rm -rf /usr/local/bin/kisa-status /etc/kisa-status.conf /etc/systemd/system/kisa-status.service /etc/systemd/system/kisa-status.timer /var/lib/kisa-status
systemctl daemon-reload
echo "지웠습니다"
"""


def install_script(url, server, token):
    """서버에서 root 로 실행할 스크립트. 토큰이 명령줄에 남지 않도록 표준 입력으로 보낸다."""
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?", url):
        raise ValueError("대시보드 주소는 http://주소:포트 형식이어야 합니다")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", server):
        raise ValueError("server 이름은 영문·숫자·-_. 64자 이하")
    out = ["set -eu", "umask 077"]
    for name, (dst, mode) in FILES.items():
        with open(os.path.join(HERE, "agent", name), encoding="utf-8") as f:
            out += [f"cat > {dst} <<'KISA_EOF'", f.read().replace("\r\n", "\n").rstrip("\n"), "KISA_EOF", f"chmod {mode} {dst}"]
    out += ["cat > /etc/kisa-status.conf <<'KISA_EOF'", f"DASH_URL={url}", f"SERVER={server}", f"TOKEN={token}", "KISA_EOF",
            "chmod 600 /etc/kisa-status.conf", "command -v restorecon >/dev/null && restorecon /usr/local/bin/kisa-status /etc/kisa-status.conf || true",
            "systemctl daemon-reload", "systemctl enable -q kisa-status.timer", "systemctl restart kisa-status.timer",
            "if systemctl start kisa-status.service; then echo '설치했고 첫 상태를 보냈습니다'",
            "else echo '설치했지만 보내지 못했습니다:'; journalctl -u kisa-status -n 5 --no-pager -o cat; exit 1; fi"]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("server")
    ap.add_argument("--url", default=env("KISA_DASH_URL"), help="서버에서 접속할 대시보드 주소 (기본: .env 의 KISA_DASH_URL)")
    ap.add_argument("--ssh", metavar="계정@주소", help="ops/servers.csv 대신 이 주소로 접속")
    ap.add_argument("--remove", action="store_true")
    ap.add_argument("--repo", default=env("KISA_REPO", os.path.dirname(HERE)), help="점검 도구 폴더 (기본: 이 프로젝트의 위 폴더)")
    a = ap.parse_args()
    try:
        if a.remove:
            script = REMOVE
        else:
            api = env("API_TOKEN")
            if not a.url or not api:
                raise ValueError("KISA_DASH_URL 과 API_TOKEN 이 필요합니다 (.env 또는 환경 변수)")
            script = install_script(a.url.rstrip("/"), a.server, status_token(api, a.server))
        if a.ssh:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*", a.ssh):
                raise ValueError("--ssh 는 계정@주소 형식이어야 합니다")
            cmd, sudo = ssh_base() + [a.ssh], "sudo -n "
        else:
            cmd, sudo = ssh_command(a.server, a.repo)
    except (OSError, ValueError) as e:
        sys.exit(str(e))
    r = subprocess.run(cmd + [f"{sudo}bash -s"], input=script.encode("utf-8"), capture_output=True, timeout=120)
    print(r.stdout.decode("utf-8", "replace").strip())
    if r.returncode != 0:
        sys.exit(r.stderr.decode("utf-8", "replace").strip()[-500:] or f"종료 코드 {r.returncode}")


if __name__ == "__main__":
    main()
