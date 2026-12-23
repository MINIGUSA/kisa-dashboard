#!/usr/bin/env bash
# 자동 배포: 저장소에 새 이미지가 있으면 받아서 교체하고, 건강하지 않으면 이전 이미지로 되돌린다.
# 서버가 "가져오는" 방식이라 밖에서 서버로 들어오는 접속이 없다. systemd 타이머가 5분마다 실행한다.
#   설치: deploy/install.sh        수동 실행: sudo /opt/kisa-dashboard/auto-deploy.sh
#   기록: journalctl -u kisa-dashboard-deploy -n 30
# 종료 코드: 0 = 변화 없음 또는 배포 성공 / 1 = 배포 실패(되돌림) / 2 = 실행 오류
set -u
DIR=${DEPLOY_DIR:-/opt/kisa-dashboard}
REPO=${DEPLOY_REPO:-ghcr.io/minigusa/kisa-dashboard}
TAG=${DEPLOY_TAG:-main}
NAME=kisa-dashboard
URL=http://127.0.0.1:8081/healthz
cd "$DIR" || exit 2
log() { echo "$*"; }

# 1) 새 이미지 확인. 태그(main)는 바뀔 수 있으므로 내용 해시(다이제스트)로 바꿔서 다룬다
docker pull -q "$REPO:$TAG" >/dev/null 2>&1 || { log "이미지를 받지 못했습니다: $REPO:$TAG"; exit 2; }
new=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REPO:$TAG" | grep "^$REPO@" | head -n 1)
[ -n "$new" ] || { log "다이제스트를 읽지 못했습니다"; exit 2; }
cur=$(grep '^IMAGE=' .env | head -n 1 | cut -d= -f2-)
[ "$new" = "$cur" ] && exit 0
if [ -f .rejected_image ] && [ "$(cat .rejected_image)" = "$new" ]; then
    exit 0      # 이미 한 번 실패해서 되돌린 이미지. 새 이미지가 나올 때까지 다시 시도하지 않는다
fi

set_image() {   # .env 의 IMAGE 줄을 바꾼다. 빈 값이면 줄을 지운다(로컬 빌드 이미지로 복귀)
    sed -i '/^IMAGE=/d' .env
    [ -n "$1" ] && echo "IMAGE=$1" >> .env
    return 0
}
healthy() {     # 컨테이너 상태가 healthy 이고 실제 요청에도 응답해야 한다. 최대 90초
    for _ in $(seq 1 30); do
        if [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null)" = healthy ] \
           && curl -fs -m 5 "$URL" >/dev/null; then return 0; fi
        sleep 3
    done
    return 1
}

log "새 이미지 발견: $new"
log "현재 이미지: ${cur:-로컬 빌드}"

# 2) 교체 → 3) 확인 → 실패하면 4) 되돌리기
set_image "$new"
docker compose up -d --no-build web >/dev/null 2>&1
if healthy; then
    echo "$cur" > .previous_image
    rm -f .rejected_image
    log "배포 완료: $(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.source"}}' "$NAME") $(docker exec "$NAME" printenv APP_VERSION 2>/dev/null)"
    docker image prune -f >/dev/null 2>&1
    exit 0
fi
log "상태 확인 실패 → 이전 이미지로 되돌립니다"
docker logs --tail 15 "$NAME" 2>&1 | sed 's/^/  | /'
echo "$new" > .rejected_image
set_image "$cur"
docker compose up -d --no-build web >/dev/null 2>&1
healthy && log "되돌리기 완료: 서비스 정상" || log "되돌리기 후에도 비정상 — 사람이 확인해야 합니다"
exit 1
