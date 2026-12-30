#!/usr/bin/env bash
# 통합 시험: 이미지를 빌드하고 웹+DB 를 실제로 띄운 뒤, 올리기·조회·인증 거부를 확인하고 정리한다.
# 운영 중인 것과 겹치지 않게 이름(ci-*)·포트(18081)·프로젝트(-p ci)를 따로 쓴다.
#   사용:  bash tests/smoke.sh          (docker 에 sudo 가 필요하면  DOCKER="sudo docker" bash tests/smoke.sh)
set -u
cd "$(dirname "$0")/.."
DOCKER=${DOCKER:-docker}
WEB_PORT=18081
API_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
# 설정은 환경 변수가 아니라 임시 파일로 넘긴다. sudo 는 환경 변수를 지우기 때문에, 변수로 넘기면
# 기본값(운영 이름·포트)이 쓰여 운영 중인 컨테이너와 충돌한다.
ENVF=$(mktemp)
cat > "$ENVF" <<EOF
NAME_PREFIX=ci
WEB_PORT=$WEB_PORT
APP_VERSION=${APP_VERSION:-ci}
IMAGE=localhost:5000/kisa-dashboard:ci
DB_PASSWORD=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
API_TOKEN=$API_TOKEN
FEED_UPDATE=off
EOF
URL=http://127.0.0.1:$WEB_PORT
C="$DOCKER compose -p ci --env-file $ENVF"
fail=0
ok()  { echo "  ok   $1"; }
bad() { echo "  FAIL $1"; fail=1; }
code() { curl -s -o /dev/null -w '%{http_code}' -m 10 "$@"; }
expect() { local want=$1 name=$2; shift 2; local got; got=$(code "$@"); [ "$got" = "$want" ] && ok "$name ($got)" || bad "$name: $want 을 기대했는데 $got"; }
cleanup() { $C down -v --remove-orphans >/dev/null 2>&1; rm -f "$ENVF"; }
trap cleanup EXIT

echo "[1] 빌드·실행"
out=$($C up -d --build 2>&1) || { bad "compose up"; echo "$out" | tail -15; exit 1; }
for i in $(seq 1 40); do [ "$(code $URL/healthz)" = 200 ] && break; sleep 2; done
expect 200 "healthz" $URL/healthz
[ "$($DOCKER exec ci id -u)" = 10001 ] && ok "root 가 아닌 사용자로 실행" || bad "컨테이너 사용자"
$DOCKER exec ci sh -c 'touch /srv/x' 2>/dev/null && bad "파일시스템이 쓰기 가능" || ok "파일시스템 읽기 전용"

echo "[2] 인증"
expect 401 "토큰 없이 올리기 거부" -X POST "$URL/api/scans?server=ci" --data-binary @tests/fixtures/scan1.json
expect 401 "틀린 토큰 거부" -X POST "$URL/api/scans?server=ci" -H "Authorization: Bearer wrong" --data-binary @tests/fixtures/scan1.json

echo "[3] 올리기"
A="Authorization: Bearer $API_TOKEN"
expect 201 "첫 점검 올리기" -X POST "$URL/api/scans?server=ci" -H "$A" --data-binary @tests/fixtures/scan1.json
expect 200 "같은 점검 다시 올리면 중복 저장 안 함" -X POST "$URL/api/scans?server=ci" -H "$A" --data-binary @tests/fixtures/scan1.json
# 점검 번호는 건너뛸 수 있으므로(중복 올리기도 번호를 하나 쓴다) 응답에서 읽는다
resp=$(curl -s -m 10 -X POST "$URL/api/scans?server=ci" -H "$A" --data-binary @tests/fixtures/scan2.json)
SID=$(echo "$resp" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
echo "$resp" | grep -q '"created":true' && [ -n "$SID" ] && ok "둘째 점검 올리기 (#$SID)" || bad "둘째 점검 올리기: $resp"
expect 400 "형식이 틀린 JSON 거부" -X POST "$URL/api/scans?server=ci" -H "$A" -d '{"tool":"other"}'
expect 400 "잘못된 서버 이름 거부" -X POST "$URL/api/scans?server=a%2Fb" -H "$A" --data-binary @tests/fixtures/scan1.json

echo "[4] 화면"
expect 200 "첫 화면" $URL/
expect 200 "서버 화면" $URL/servers/ci
expect 404 "없는 서버" $URL/servers/none
page=$(curl -s -m 10 $URL/servers/ci)
echo "$page" | grep -q "U-06" && ok "직전 대비 바뀐 항목(U-06) 표시" || bad "변화 항목이 안 보임"
scan=$(curl -s -m 10 "$URL/scans/$SID")
echo "$scan" | grep -q "&lt;b&gt;" && ! echo "$scan" | grep -q "<b>태그" && ok "입력값 HTML 이스케이프" || bad "이스케이프 안 됨"
curl -s -D - -o /dev/null -m 10 $URL/ | grep -qi "content-security-policy" && ok "보안 헤더" || bad "보안 헤더 없음"

echo "[5] CVE"
CVE='{"collected_at":"2026-12-26T10:00:00+09:00","cves":[{"id":"CVE-2020-0001","severity":"Moderate","packages":["pkg-kev"]},{"id":"CVE-2020-0002","severity":"Critical","packages":["pkg-epss"]}]}'
expect 404 "수집 전 CVE 화면" $URL/servers/ci/cves
expect 401 "토큰 없이 CVE 올리기 거부" -X POST "$URL/api/cves?server=ci" -d "$CVE"
expect 201 "CVE 올리기" -X POST "$URL/api/cves?server=ci" -H "$A" -d "$CVE"
expect 400 "틀린 CVE 번호 거부" -X POST "$URL/api/cves?server=ci" -H "$A" -d '{"collected_at":"2026-12-26T10:00:00+09:00","cves":[{"id":"x","severity":"Low","packages":[]}]}'
curl -s -m 10 $URL/servers/ci/cves | grep -q "실제 악용 여부 확인 전" && ok "목록을 못 받았을 때 '악용 없음'으로 표시하지 않음" || bad "KEV 미수신 표시"
expect 200 "데이터 없는 동향 화면" $URL/trends
# 외부 접속 없이 작은 표본을 실제 저장 함수로 넣는다
$DOCKER exec -i ci python - <<'PY' && ok "KEV·EPSS 저장" || bad "KEV·EPSS 저장"
from datetime import date
from app import feeds
from app.main import db
with db() as c:
    feeds.store_kev(c, [dict(cve="CVE-2020-0001", vendor="V&<b>", product="P", name="<i>Known bug", added=date.today(), ransomware=True, description="d")])
    feeds.store_epss(c, {"CVE-2020-0001": (0.01, 0.5), "CVE-2020-0002": (0.9, 0.99)}, [("CVE-2020-0002", 0.1, 0.9)])
    feeds.mark(c, "kev", "1건"); feeds.mark(c, "epss", "2건")
    feeds.mark(c, "epss", error="timeout")
    assert c.execute("SELECT ok_at IS NOT NULL AND note = '2건' AS ok FROM feeds WHERE name = 'epss'").fetchone()["ok"]
assert not feeds.due(db, "kev")
PY
page=$(curl -s -m 10 $URL/servers/ci/cves)
[ "$(echo "$page" | grep -o "pkg-kev\|pkg-epss" | head -1)" = pkg-kev ] && ok "실제 악용된 것이 악용 확률보다 먼저" || bad "정렬 순서"
expect 200 "CVE 필터" "$URL/servers/ci/cves?only=kev"
page=$(curl -s -m 10 $URL/trends)
echo "$page" | grep -q "&lt;i&gt;Known bug" && ! echo "$page" | grep -q "<i>Known" && ok "동향 화면 이스케이프" || bad "동향 화면 이스케이프"
echo "$page" | grep -q 'href="/servers/ci/cves"' && ok "내 서버 해당 표시" || bad "내 서버 해당 표시"
echo "$page" | grep -q "최근 갱신 실패: timeout" && ok "갱신 실패를 화면에 표시" || bad "갱신 실패 표시"
expect 200 "제조사 필터" "$URL/trends?vendor=V%26%3Cb%3E"

echo "[6] 서버 상태"
ST='{"os":"Test OS","uptime":90000,"cores":2,"cpu":12.5,"mem":40,"mem_total_mb":2048,"disk":95,"disk_total_gb":40,"disk_mount":"/","services":[{"kind":"web","name":"app","port":8080,"ok":false},{"kind":"db","name":"db","port":null,"ok":true}]}'
tok() { $DOCKER exec ci python -c "import os,sys; from app.status import status_token; print(status_token(os.environ['API_TOKEN'], sys.argv[1]))" "$1"; }
S="Authorization: Bearer $(tok ci)"
expect 401 "토큰 없이 상태 올리기 거부" -X POST "$URL/api/status?server=ci" -d "$ST"
expect 401 "다른 서버의 상태 토큰 거부" -X POST "$URL/api/status?server=ci" -H "Authorization: Bearer $(tok other)" -d "$ST"
expect 401 "상태 토큰으로 점검 결과 올리기 거부" -X POST "$URL/api/scans?server=ci" -H "$S" --data-binary @tests/fixtures/scan1.json
expect 200 "상태 올리기" -X POST "$URL/api/status?server=ci" -H "$S" -d "$ST"
expect 200 "같은 서버 상태 다시 올리기" -X POST "$URL/api/status?server=ci" -H "$S" -d "$ST"
expect 400 "틀린 상태 거부" -X POST "$URL/api/status?server=ci" -H "$S" -d '{"cpu":200}'
expect 200 "점검한 적 없는 서버의 상태" -X POST "$URL/api/status?server=only" -H "Authorization: Bearer $(tok only)" -d "$ST"
expect 200 "점검한 적 없는 서버 화면" $URL/servers/only
page=$(curl -s -m 10 $URL/)
echo "$page" | grep -q "응답 없음" && echo "$page" | grep -q "켜짐" && ok "첫 화면에 서버 상태 표시" || bad "서버 상태 표시"
curl -s -m 10 $URL/servers/ci | grep -q "최근 24시간" && ok "서버 화면에 사용률 그래프" || bad "사용률 그래프"
$DOCKER exec -i ci python - <<'PY' && ok "시각을 4분 전으로 바꿈" || bad "시각 바꾸기"
from app.main import db
with db() as c:
    c.execute("UPDATE server_status SET received_at = now() - interval '4 minutes'")
PY
page=$(curl -s -m 10 $URL/)
echo "$page" | grep -q "연결 안 됨" && ! echo "$page" | grep -q ">켜짐<" && ok "3분 넘게 소식이 없으면 연결 안 됨" || bad "연결 안 됨 표시"

echo "[7] 데이터 유지"
$C restart web >/dev/null 2>&1; for i in $(seq 1 30); do [ "$(code $URL/healthz)" = 200 ] && break; sleep 2; done
curl -s -m 10 $URL/api/servers | grep -q '"server":"ci"' && ok "웹 재시작 후에도 기록 유지" || bad "기록이 사라짐"

[ $fail = 0 ] && echo "통합 시험 통과" || { echo "통합 시험 실패"; $C logs web | tail -20; }
exit $fail
