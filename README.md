# KISA 점검 결과 대시보드

[![ci](https://github.com/MINIGUSA/kisa-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/MINIGUSA/kisa-dashboard/actions/workflows/ci.yml)

서버 취약점 점검 도구 [kisa-unix](https://github.com/MINIGUSA/kisa-unix)(KISA 2026 상세가이드 Unix U-01~U-67)의 결과(JSON)와 서버 상태(CPU·메모리·디스크·실행 중인 서비스)를 받아, 서버별 현황을 한 화면에서 보여 주는 서비스입니다. 컨테이너 2개(웹 + DB)로 구성했습니다.

기능보다 **운영 과정**을 연습하려고 만든 개인 프로젝트입니다. 코드를 올리면 시험 → 보안 검사 → 이미지 게시 → 서버 자동 배포 → 실패 시 되돌리기까지 사람 손 없이 진행됩니다. 개인 실습 VM(Rocky Linux 9) 1대에서 운영하고 있습니다.

| 구분 | 내용 |
|---|---|
| 웹 | FastAPI + Jinja2, PostgreSQL 17. 올리기 API 는 토큰 인증 |
| 컨테이너 | 2단계 빌드, root 아닌 사용자, 읽기 전용 파일시스템, capability 전부 제거 |
| CI | 단위 시험 → 이미지 빌드·통합 시험(42가지) → Trivy 보안 검사. 매주 월요일에도 실행 |
| CD | 통과한 이미지만 GHCR 에 게시 → 서버가 5분마다 확인해 교체, 비정상이면 이전 이미지로 복귀 |
| 공급망 | 외부 액션과 Trivy 를 커밋 해시·다이제스트로 고정, 패키지 버전 고정 |

## 화면

서버 현황: 켜짐 여부, 자원 사용률, 실행 중인 서비스, 최근 점검 결과. 30초마다 새로 고칩니다

![서버 현황](docs/img/home.png)

점검 상세: 판정별 필터, 항목마다 판정 사유와 근거(실행한 명령·출력)

![점검 상세](docs/img/scan.png)

## 구성

```
점검 도구(PC) ──scan JSON──▶ web (FastAPI, 8081) ──▶ db (PostgreSQL, 외부 비공개)
                 API 토큰                  ▲           볼륨 db_data
각 서버(systemd 타이머, 1분) ──상태 JSON────┘
                 서버별 상태 전용 토큰
```

| 파일 | 내용 |
|---|---|
| `app/main.py` | 웹 화면(`/`, `/servers/<이름>`, `/scans/<번호>`, `/servers/<이름>/cves`, `/trends`)과 API(`POST /api/scans`, `POST /api/cves`, `POST /api/status`, `GET /api/servers`, `/healthz`) |
| `app/cve.py`, `app/feeds.py` | CVE 검증·계산(순수 함수), 공개 취약점 데이터 자동 갱신 |
| `app/status.py` | 서버 상태 검증, 상태 전용 토큰, 그래프 계산. DB 와 무관한 순수 함수 |
| `agent/` | 서버에서 상태를 읽어 보내는 bash 스크립트와 systemd 타이머. 추가로 설치하는 패키지 없음 |
| `tools/` | PC 에서 쓰는 도구: 점검 결과·CVE 올리기(`push_scan.py`), 상태 전송 설치(`install_status.py`) |
| `app/ingest.py` | 점검 결과 JSON 검증·변환, 두 점검 비교. DB 와 무관한 순수 함수 |
| `tests/` | 단위 시험(`test_*.py`), 통합 시험(`smoke.sh`), 보안 검사(`scan.sh`) |
| `Dockerfile` | 웹 이미지. root 가 아닌 사용자(uid 10001), healthcheck 포함 |
| `compose.yml` | web + db. DB 가 healthy 가 된 뒤 web 시작. DB 포트는 밖으로 열지 않음 |
| `deploy/` | 서버용 자동 배포 스크립트, systemd 서비스·타이머, 설치 스크립트 |
| `requirements.in` / `requirements.txt` | 직접 쓰는 패키지 / 버전까지 고정한 설치 목록 |
| `tools/push_scan.py` | 점검 결과를 올리는 도구 (전체 버전 점검 도구와 함께 사용) |
| `.env` | 비밀값(DB 비밀번호, API 토큰). git 에 올리지 않는다. 형식은 `.env.example` |

## CVE 화면

설정 점검(KISA 항목)만으로는 설치된 프로그램의 알려진 결함이 보이지 않아 추가했습니다. KISA U-64(보안 패치)를 CVE 단위로 풀어 봅니다.

| 화면 | 내용 |
|---|---|
| `/servers/<이름>/cves` | 서버에 아직 설치하지 않은 보안 패치의 CVE. **실제 악용 → 악용 확률** 순서로 정렬해 먼저 패치할 것을 고른다 |
| `/trends` | 새로 악용이 확인된 취약점, 월별 추이, 제조사별 수, 일주일 새 악용 확률이 오른 CVE, 그중 내 서버에 해당하는 것 |

- 자료: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)(실제 악용이 확인된 목록), [FIRST EPSS](https://www.first.org/epss/)(30일 안에 악용될 확률). 12시간마다 스스로 갱신한다.
- **서버의 CVE 목록을 외부에 보내지 않는다.** 조회 API 에 물어보면 어떤 취약점이 남아 있는지 드러나므로, 전체 파일을 받아 DB 안에서 대조한다.
- 자료를 못 받았으면 "악용 0건"이 아니라 "확인 전"으로 표시하고, 갱신 실패도 화면에 남긴다.
- 한계: `dnf updateinfo` 를 쓰므로 Rocky·RHEL 계열만 된다. 패치가 아직 없는 취약점, 직접 설치한 프로그램, 컨테이너 안은 보지 못한다. 서버 목록은 올릴 때만 바뀐다.

## 결과 올리기

```bash
curl -X POST "http://<서버>:8081/api/scans?server=<이름>" \
     -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
     --data-binary @scan.json          # kisa-unix 의 점검 결과 JSON
```

## 서버 상태 보내기 (v0.4.0 부터)

```bash
python tools/install_status.py <서버>            # 설치. 1분마다 상태를 보낸다
python tools/install_status.py <서버> --remove   # 지우기
ssh <서버> sudo /usr/local/bin/kisa-status --print              # 보내지 않고 내용만 보기
```

- **서버가 보내는 방식(push)** 이다. 대시보드가 서버에 접속하지 않으므로 SSH 키를 대시보드에 둘 필요가 없다.
- **토큰은 서버마다 다르다.** `HMAC-SHA256(API_TOKEN, "status:<서버>")` 로 만들며, 그 서버의 상태만 올릴 수 있다. 서버 한 대가 뚫려도 점검 결과나 다른 서버의 상태를 꾸며 낼 수 없다.
- 웹은 실제로 요청해 보고 정상 여부를 판단한다. 정상이던 서비스가 사라지면 24시간 동안 "응답 없음"으로 표시한다.
- 3분 동안 소식이 없으면 "연결 안 됨". 상태를 보낸 적이 없는 서버와 구별한다.
- 보내는 프로그램은 root 로 실행되지만 systemd 로 쓰기 위치와 권한을 제한했다.

설계와 다른 방법과의 비교: [docs/server-status.md](docs/server-status.md)

## 배포: 자동 (v0.2.0 부터)

```
git push ─▶ GitHub Actions: 단위 시험 → 빌드·통합 시험 → 보안 검사 ─통과─▶ 이미지 게시 (ghcr.io/minigusa/kisa-dashboard:main)
                                                                              │
서버(systemd 타이머, 5분마다): 새 이미지가 있나? ◀──────── 서버가 가져간다 ──────┘
   └─ 있으면 받아서 web 교체 → 90초 안에 healthy + /healthz 응답 확인
        ├─ 정상: 끝. 이전 이미지 기록
        └─ 비정상: 이전 이미지로 되돌리고, 그 이미지는 다시 시도하지 않음
```

- **서버가 가져오는 방식(pull)** 이다. GitHub 는 서버에 접속하지 않고, 서버에는 GitHub 자격 증명이 없다(공개 이미지). 공개 저장소에 자체 러너를 붙이면 외부에서 보낸 코드가 내 서버에서 실행될 수 있어 쓰지 않았다.
- **시험을 통과한 바로 그 이미지**를 게시한다(다시 빌드하지 않음). 서버는 태그가 아니라 내용 해시(다이제스트)로 실행하므로 무엇이 돌고 있는지 정확히 안다.
- 버전은 `VERSION` 파일 + 커밋 앞 7자리(예: `0.2.0-f1f893e`). 화면 왼쪽 위에 표시된다.
- 배포 스크립트는 root 로 실행되므로 일반 계정이 고칠 수 없는 `/opt/kisa-dashboard`(root 소유)에 둔다.

```bash
# 서버에 처음 설치: 비밀값 만들기(값은 화면에 찍지 않는다) → 설치
umask 077
printf "DB_PASSWORD=%s\nAPI_TOKEN=%s\n" "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > .env
sudo bash deploy/install.sh                           # /opt/kisa-dashboard 에 복사, 5분 타이머 등록

systemctl list-timers kisa-dashboard-deploy.timer     # 다음 실행 시각
sudo journalctl -u kisa-dashboard-deploy -n 30        # 배포 기록
sudo systemctl start kisa-dashboard-deploy.service    # 5분을 기다리지 않고 지금 확인
```

확인한 것(2026-12-23, 실습 VM): 첫 자동 배포 후 기록 유지, 일부러 응답하지 않는 이미지를 넣었을 때 실패 감지 → 이전 이미지 복귀 → 같은 이미지 재시도 안 함. 한계: 교체하는 동안 수 초, 고장 난 이미지일 때는 확인 시간(최대 90초)만큼 서비스가 멈춘다(컨테이너 1개라 무중단이 아님).

직접 빌드해서 띄우기(자동 배포 없이): `sudo docker compose up -d --build`

## 시험과 CI

```bash
python -m unittest discover -s tests            # 단위 시험 (PC 에서 바로)
DOCKER="sudo docker" bash tests/smoke.sh         # 통합 시험 (Docker 가 있는 곳). 이미지를 빌드하고 웹+DB 를 실제로 띄워 42가지를 확인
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
`.github/workflows/ci.yml` 은 GitHub 에 올릴 때마다, 그리고 매주 월요일에 같은 시험을 자동으로 돌린다(단위 시험 → 빌드·통합 시험 → 보안 검사 → main 이면 이미지 게시). 외부 액션과 Trivy 는 태그가 아닌 해시로 고정했다.

## 보안 설계

- **비밀값은 이미지·compose·git 어디에도 없다.** 서버의 `.env`(권한 600)에서만 읽는다.
- **올리기는 토큰 인증.** 토큰 없이 올리면 401. 조회 화면은 내부망 전용이라 인증이 없다. 외부에 열려면 로그인과 HTTPS 가 필요하다(다음 과제).
- **DB 는 네트워크로 격리.** `ports` 가 없어 같은 compose 네트워크의 web 만 접속할 수 있다.
- **web 컨테이너 최소 권한.** root 아님, 파일시스템 읽기 전용, 권한(capability) 모두 제거.
- **입력 검증.** 본문 5MB 제한, 형식이 틀린 JSON 은 400, SQL 은 전부 매개변수 바인딩, 화면 출력은 자동 이스케이프.
- 점검 결과의 비밀번호 해시·개인 키는 점검 도구가 이미 가려서 내보낸다.

## 한계와 다음 과제

- 개인 실습 VM 1대에서만 운영했습니다. 컨테이너가 하나라 배포 중 수 초 동안 멈춥니다(무중단 아님).
- 조회 화면에 로그인이 없고 HTTPS 가 아닙니다. 내부망에서만 씁니다.
- 알림이 없습니다. 서비스가 멈춰도 화면을 봐야 알 수 있습니다.
- 상태 전송이 HTTP 라 같은 네트워크에서 토큰을 엿볼 수 있습니다. 그래서 상태 전용 토큰으로 권한을 줄였습니다.
- 기반 이미지(debian)에 수정판이 없는 취약점이 남아 있습니다. 더 작은 기반 이미지로 바꿔 비교할 예정입니다.
- DB 백업·복구 절차는 아직 자동화하지 않았습니다.

## 만든 방식

구성과 보안 설계, 배포 방식의 선택, 실습 VM 에서의 확인은 직접 했습니다. 코드 작성에는 AI 코딩 도구(Claude Code)를 사용했습니다.

MIT License ([LICENSE](LICENSE))
