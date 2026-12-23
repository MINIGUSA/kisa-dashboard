# KISA 점검 결과 대시보드 (웹)
# 2단계 빌드: 설치 도구(pip)는 빌드 단계에서만 쓰고, 실행 이미지에는 넣지 않는다.
#   → pip 안에 들어 있는 라이브러리(urllib3, msgpack 등)의 취약점이 실행 이미지에서 사라진다.

# ---- 1단계: 의존성 설치 ----
FROM python:3.13-slim AS build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- 2단계: 실행 이미지 ----
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=Asia/Seoul
# 이미지가 어느 저장소에서 나왔는지 표시 (GitHub 가 패키지를 저장소와 연결한다)
LABEL org.opencontainers.image.source="https://github.com/MINIGUSA/kisa-dashboard" \
      org.opencontainers.image.licenses="MIT"

# 실행에 필요 없는 설치 도구 제거 + root 가 아닌 전용 사용자
RUN python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python3.13/ensurepip /root/.cache \
 && useradd --system --uid 10001 --no-create-home app
WORKDIR /srv

# 의존성 먼저(잘 안 바뀜) → 코드 나중(자주 바뀜). 코드만 고치면 앞 단계는 캐시를 쓴다.
COPY --from=build /install /usr/local
COPY app/ app/

ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}

USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=4s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
