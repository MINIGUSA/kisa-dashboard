#!/usr/bin/env bash
# 서버에 자동 배포를 설치한다 (root 로 실행). 이 저장소를 받은 폴더에서:  sudo bash deploy/install.sh
# root 가 실행하는 스크립트를 일반 계정이 고칠 수 있는 곳(홈 폴더)에 두면 권한 상승 통로가 된다.
# 그래서 /opt/kisa-dashboard (root 소유) 에 복사해서 쓴다.
set -eu
[ "$(id -u)" = 0 ] || { echo "root 로 실행하세요: sudo bash deploy/install.sh"; exit 2; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
DST=/opt/kisa-dashboard
install -d -m 755 -o root -g root "$DST"
install -m 644 -o root -g root "$SRC/compose.yml" "$DST/compose.yml"
install -m 755 -o root -g root "$SRC/deploy/auto-deploy.sh" "$DST/auto-deploy.sh"
if [ ! -f "$DST/.env" ]; then
    if [ -f "$SRC/.env" ]; then install -m 600 -o root -g root "$SRC/.env" "$DST/.env"
    else echo "$DST/.env 가 없습니다. .env.example 을 참고해 만드세요"; exit 2; fi
fi
chmod 600 "$DST/.env"; chown root:root "$DST/.env"
install -m 644 -o root -g root "$SRC/deploy/kisa-dashboard-deploy.service" /etc/systemd/system/
install -m 644 -o root -g root "$SRC/deploy/kisa-dashboard-deploy.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kisa-dashboard-deploy.timer
echo "설치 완료. 다음 실행: $(systemctl list-timers kisa-dashboard-deploy.timer --no-legend | awk '{print $1, $2}')"
