# KISA 점검 결과 대시보드

KISA 서버 취약점 점검 도구(이 폴더의 위 폴더, `D:\01.Study\02.KISA-CIIP`)의 결과(JSON)를 받아 저장하고,
서버별 현황과 직전 점검 대비 변화를 웹으로 보여 주는 서비스. 컨테이너 2개(웹 + DB)로 구성한다.

DevOps 공부에서 "계속 배포하고 고쳐 나갈 서비스"로 쓰려고 만들었다. 2026-12-20 에 lab2 에 처음 배포(v0.1.0).

## 구성

```
PC (점검 도구) ──scan JSON──▶ web (FastAPI, 8081) ──▶ db (PostgreSQL, 외부 비공개)
                  API 토큰                             볼륨 db_data
```

| 파일 | 내용 |
|---|---|
| `app/main.py` | 웹 화면 3개(`/`, `/servers/<이름>`, `/scans/<번호>`)와 API(`POST /api/scans`, `GET /api/servers`, `/healthz`) |
| `app/ingest.py` | 점검 결과 JSON 검증·변환, 두 점검 비교. DB 와 무관한 순수 함수 |
| `tests/test_ingest.py` | 위 모듈의 단위 테스트 (`python tests/test_ingest.py`) |
| `Dockerfile` | 웹 이미지. root 가 아닌 사용자(uid 10001), healthcheck 포함 |
| `compose.yml` | web + db. DB 가 healthy 가 된 뒤 web 시작. DB 포트는 밖으로 열지 않음 |
| `requirements.in` / `requirements.txt` | 직접 쓰는 패키지 / 버전까지 고정한 설치 목록 |
| `tools/push_scan.py` | PC 에서 점검 결과를 올리는 도구 |
| `.env` | 비밀값(DB 비밀번호, API 토큰). git 에 올리지 않는다. 형식은 `.env.example` |

## 쓰는 법 (PC, PowerShell)

```powershell
cd D:\01.Study\02.KISA-CIIP\dashboard
python tools\push_scan.py lab2 --run          # lab2 를 지금 점검해서 올린다
python tools\push_scan.py lab2 scan.json      # 저장해 둔 결과 파일을 올린다
```

브라우저: `http://<lab2 주소>:8081`

## 배포 (lab2, `~/lab/kisa-dashboard`)

```bash
# 처음 한 번: 비밀값 만들기 (값은 화면에 찍지 않는다)
umask 077
printf "APP_VERSION=0.1.0\nDB_PASSWORD=%s\nAPI_TOKEN=%s\n" "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > .env

sudo docker compose build          # 이미지 만들기
sudo docker compose up -d          # 실행
sudo docker compose ps             # 둘 다 healthy 인지
curl -s localhost:8081/healthz     # ok
sudo docker push localhost:5000/kisa-dashboard:0.1.0    # 저장소에 올려 두기
```

새 버전: 코드를 고치고 `.env` 의 `APP_VERSION` 을 올린 뒤 `build` → `up -d`. 화면 왼쪽 위에 버전이 표시된다.

## 시험과 CI

```bash
python tests/test_ingest.py                      # 단위 시험 (PC 에서 바로)
DOCKER="sudo docker" bash tests/smoke.sh         # 통합 시험 (lab2). 이미지를 빌드하고 웹+DB 를 실제로 띄워 17가지를 확인
```

```bash
DOCKER="sudo docker" bash tests/scan.sh localhost:5000/kisa-dashboard:0.1.1    # 보안 검사 (Trivy)
```

보안 검사는 세 가지를 본다: 이미지 취약점, Dockerfile·compose 설정, 저장소에 섞인 비밀값.
**수정판이 나와 있는 HIGH·CRITICAL 취약점이 있으면 실패**한다. 수정판이 아직 없는 것은 개수만 보여 준다(고칠 방법이 없는 것으로 배포를 막지 않기 위해).

첫 검사(v0.1.0)에서 HIGH 5건이 나왔다. 전부 `pip` 안에 들어 있는 라이브러리(urllib3, msgpack, setuptools)였고,
실행에는 pip 가 필요 없으므로 2단계 빌드로 바꿔 실행 이미지에서 pip 를 뺐다(v0.1.1) → 0건.
남은 것은 기반 이미지(debian)의 수정판 없는 취약점이며, 기반 이미지를 더 작은 것으로 바꾸는 것이 다음 개선이다.

통합 시험은 이름(`ci`, `ci-db`)·포트(18081)·볼륨을 따로 써서 운영 중인 대시보드를 건드리지 않고, 끝나면 스스로 지운다.
`.github/workflows/ci.yml` 은 GitHub 에 올릴 때마다, 그리고 매주 월요일에 같은 시험을 자동으로 돌린다(단위 시험 → 빌드·통합 시험 → 보안 검사). 외부 액션과 Trivy 는 태그가 아닌 해시로 고정했다.

## 보안 설계 (면접에서 설명할 것)

- **비밀값은 이미지·compose·git 어디에도 없다.** 서버의 `.env`(권한 600)에서만 읽는다.
- **올리기는 토큰 인증.** 토큰 없이 올리면 401. 보기는 랩 내부용이라 인증이 없다 → 외부에 열려면 로그인이 필요하다(다음 과제).
- **DB 는 네트워크로 격리.** `ports` 가 없어 같은 compose 네트워크의 web 만 접속할 수 있다.
- **web 컨테이너 최소 권한.** root 아님, 파일시스템 읽기 전용, 권한(capability) 모두 제거.
- **입력 검증.** 본문 5MB 제한, 형식이 틀린 JSON 은 400, SQL 은 전부 매개변수 바인딩, 화면 출력은 자동 이스케이프.
- 점검 결과의 비밀번호 해시·개인 키는 점검 도구가 이미 가려서 내보낸다.

## 다음에 해 볼 것

| 순서 | 과제 | 배우는 것 |
|---|---|---|
| 1 | 화면 문구 하나 고쳐 v0.1.1 배포, 다시 v0.1.0 으로 롤백 | 태그와 롤백 |
| 2 | `docker compose down` 후 `up` → 기록이 남아 있는지. `down -v` 는? | 볼륨 |
| 3 | DB 백업·복구: `docker exec kisa-dashboard-db pg_dump -U kisa kisa > backup.sql` | 운영 |
| 4 | DB 컨테이너를 죽여 보고 `/healthz` 와 Portainer 상태 변화를 본다 | 장애 진단 |
| 5 | GitHub 에 올려 Actions 가 실제로 도는 것 확인, 일부러 시험을 깨뜨려 빨간불 보기 | CI (06_CICD) |
| 6 | 기반 이미지를 alpine 등으로 바꿔 취약점 수·크기 비교 | DevSecOps (09) |
| 7 | 조회 화면에 로그인 추가, HTTPS(리버스 프록시) | 보안 |
