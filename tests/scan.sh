#!/usr/bin/env bash
# 보안 검사(Trivy): ① 이미지 취약점 ② Dockerfile·compose 설정 ③ 저장소에 섞인 비밀값
# 기준: 수정판이 나와 있는 HIGH·CRITICAL 이 있으면 실패. 수정판이 없는 것은 표로만 보여 준다.
#   사용:  bash tests/scan.sh <이미지>        (sudo 가 필요하면  DOCKER="sudo docker" bash tests/scan.sh <이미지>)
# Trivy 는 2026-03 공급망 사고가 있었던 도구라 태그가 아닌 다이제스트(내용 해시)로 고정해서 쓴다.
set -u
cd "$(dirname "$0")/.."
DOCKER=${DOCKER:-docker}
IMAGE=${1:?검사할 이미지 이름이 필요합니다}
TRIVY=ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
T="$DOCKER run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy_cache:/root/.cache -v $PWD:/src:ro $TRIVY"
fail=0

echo "[1] 이미지 취약점: 전체 현황"
$T image -q --scanners vuln "$IMAGE" 2>&1 | grep -E "^Total:|\(debian|\(alpine|^Python" || true

echo "[2] 이미지 취약점: 수정판이 있는 HIGH·CRITICAL (있으면 실패)"
$T image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --table-mode detailed --exit-code 1 "$IMAGE" && echo "  ok   없음" || { echo "  FAIL 위 표의 패키지를 올려야 합니다"; fail=1; }

echo "[3] 설정 검사: Dockerfile, compose.yml (HIGH·CRITICAL 이면 실패)"
$T config -q --severity HIGH,CRITICAL --table-mode detailed --exit-code 1 /src && echo "  ok   없음" || { echo "  FAIL"; fail=1; }

echo "[4] 비밀값 검사: 저장소 파일 (.env 는 git 에 없으므로 제외)"
$T fs -q --scanners secret --skip-files .env --table-mode detailed --exit-code 1 /src && echo "  ok   없음" || { echo "  FAIL"; fail=1; }

[ $fail = 0 ] && echo "보안 검사 통과" || echo "보안 검사 실패"
exit $fail
