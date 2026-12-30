#!/usr/bin/env bash
# 이 서버의 상태(CPU·메모리·디스크·실행 중인 서비스)를 읽어 대시보드로 보낸다. 서버 설정은 바꾸지 않는다.
# systemd 타이머가 1분마다 실행한다. 설치: tools/install_status.py
#   보내지 않고 내용만 보기:  sudo /usr/local/bin/kisa-status --print
# 필요한 것: bash, coreutils, awk, ss, curl (Rocky 9 기본 설치에 모두 들어 있음)
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
STATE=${STATE_DIRECTORY:-/var/lib/kisa-status}
FORGET=86400        # 정상이던 서비스가 사라졌을 때 "응답 없음"으로 보고하는 기간(초)
REPROBE=600         # 웹이 아니라고 확인한 포트를 다시 확인하는 간격(초)
now=$(date +%s)

clean() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._-' | cut -c1-60; }

# ---- 자원 ----
cpu_now() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9, $5+$6; exit}' /proc/stat; }     # 전체, 쉰 시간
cpu_percent() {     # 지난번 보낸 때부터의 평균. 처음이거나 재부팅했으면 1초 동안 잰다
    local cur pt=0 pi=0
    cur=$(cpu_now)
    [ -r "$STATE/cpu" ] && read -r pt pi < "$STATE/cpu"
    if ! awk -v c="${cur% *}" -v p="${pt:-0}" 'BEGIN{exit !(p > 0 && c > p)}'; then
        read -r pt pi <<< "$cur"; sleep 1; cur=$(cpu_now)
    fi
    [ -w "$STATE" ] && echo "$cur" > "$STATE/cpu"
    echo "$cur $pt $pi" | awk '{t=$1-$3; i=$2-$4; v=(t>0)?100*(t-i)/t:0; if(v<0)v=0; if(v>100)v=100; printf "%.1f", v}'
}
mem_info() { awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{printf "%.1f %d", 100*(t-a)/t, t/1024}' /proc/meminfo; }
disk_info() {       # 가장 많이 찬 파일시스템: 사용률, 크기(GB), 위치. 작은 부팅 영역(/boot)은 뺀다
    df -P -k -l -x tmpfs -x devtmpfs -x overlay -x squashfs -x iso9660 2>/dev/null |
        awk 'NR>1 && $1 ~ /^\/dev\// && $2>0 && $6 !~ /^\/boot/ {u=$5; sub("%","",u); if (n++==0 || u+0>m) {m=u+0; g=$2/1048576; p=$6}} END{printf "%d %d %s", m, g+0.5, p}'
}

# ---- 서비스: 한 줄에 하나씩  종류|이름|포트|정상(1/0) ----
http_code() {       # 주소:포트 에 웹 요청. http 가 안 되면 https. 응답이 없으면 000
    local s c
    for s in http https; do
        c=$(curl -ks -o /dev/null -m 3 -w '%{http_code}' "$s://$1/" 2>/dev/null)
        [ "${c:-000}" != 000 ] && { echo "$c"; return; }
    done
    echo 000
}
good() { [ "$1" != 000 ] && [ "$1" -lt 500 ] && echo 1 || echo 0; }

find_services() {
    local name image state ports p kind ok outside addr port proc host code
    declare -A cname cok ckind seen
    if command -v docker >/dev/null; then
        while IFS='|' read -r name image state ports; do
            [ -n "$name" ] || continue
            ok=1; case $state in *unhealthy*|Restarting*|*Paused*) ok=0 ;; esac
            image=${image##*/}
            case $image in *postgres*|*mysql*|*mariadb*|*redis*|*valkey*|*mongo*) kind=db ;; *) kind=container ;; esac
            outside=0
            for p in $(printf '%s' "$ports" | tr ',' '\n' | grep -v '^ *127\.' | grep -oE ':[0-9]+(-[0-9]+)?->' | grep -oE '[0-9]+' | sort -u); do
                cname[$p]=$(clean "$name"); cok[$p]=$ok; ckind[$p]=$kind; outside=1
            done
            [ $outside = 1 ] && continue
            # 한 번 돌고 끝나는 작업(자동 재시작 없음)은 사라져도 고장이 아니므로 기억하지 않게 once 를 붙인다
            p=""; [ $kind = container ] && [ "$(timeout 5 docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$name" 2>/dev/null)" = no ] && p="|once"
            echo "$kind|$(clean "$name")||$ok$p"
        done < <(timeout 10 docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null)
    fi
    while read -r addr proc; do
        port=${addr##*:}; host=${addr%:*}; host=${host%%%*}
        case $host in 127.*|'[::1]'|'[::ffff:127.'*|'[fe80'*) continue ;; '*'|0.0.0.0|'[::]') host=127.0.0.1 ;; esac
        [ -n "${seen[$port]:-}" ] && continue
        seen[$port]=1
        proc=$(clean "$proc"); name=${cname[$port]:-$proc}
        case $proc in
            k3s*|kube*|containerd)      # 쿠버네티스는 API 포트 하나로 대표한다
                [ "$port" = 6443 ] && echo "k8s|$proc|$port|$(good "$(http_code "$host:$port")")"
                continue ;;
            sshd) echo "ssh|sshd|$port|1"; continue ;;
            postgres|postmaster|mysqld|mariadbd|redis-server|valkey-server|mongod) echo "db|$proc|$port|1"; continue ;;
        esac
        [ "${ckind[$port]:-}" = db ] && { echo "db|$name|$port|${cok[$port]}"; continue; }
        if grep -q "^other|$name|$port|" "$STATE/checked" 2>/dev/null; then echo "other|$name|$port|1"; continue; fi
        code=$(http_code "$host:$port")
        if [ "$code" != 000 ]; then
            ok=$(good "$code"); [ "${cok[$port]:-1}" = 0 ] && ok=0
            echo "web|$name|$port|$ok"
        elif grep -q "^web|[^|]*|$port|" "$STATE/known" 2>/dev/null; then
            echo "web|$name|$port|0"            # 전에 웹이던 포트가 열려 있지만 대답이 없다
        else
            echo "other|$name|$port|1"
        fi
    done < <(ss -ltnpH 2>/dev/null | awk '{p=""; if (match($0, /\(\("[^"]+"/)) p=substr($0, RSTART+3, RLENGTH-4); print $4, p}')
}

remember() {        # 기억해 둔 서비스와 비교해 사라진 것을 "0"으로 덧붙이고, 기억을 새로 쓴다
    [ -w "$STATE" ] || { cat; return; }
    touch "$STATE/known" "$STATE/checked"
    awk -F'|' -v OFS='|' -v now="$now" -v forget=$FORGET -v reprobe=$REPROBE -v dir="$STATE" '
        FILENAME == dir "/known"   { old[$1 OFS $2 OFS $3] = $4; next }
        FILENAME == dir "/checked" { seen[$1 OFS $2 OFS $3] = $4; next }
        { key = $1 OFS $2 OFS $3; print key, $4; cur[key] = 1; name[$2] = 1; if ($3 != "") port[$3] = 1
          if ($1 == "other") { t = (key in seen) ? seen[key] : now; if (now - t < reprobe) print key, t > (dir "/checked.new"); next }
          if ($1 == "ssh" || $5 == "once") next
          if ($4 == 1) print key, now > (dir "/known.new")
          else if (key in old && now - old[key] < forget) print key, old[key] > (dir "/known.new") }
        END { for (key in old) { split(key, k, "|")
                # 같은 포트나 같은 컨테이너가 다른 이름표로 나왔으면 사라진 것이 아니다
                if (!(key in cur) && !(k[3] != "" ? k[3] in port : k[2] in name) && now - old[key] < forget) {
                    print key, 0; print key, old[key] > (dir "/known.new") } } }
    ' "$STATE/known" "$STATE/checked" -
    for f in known checked; do
        if [ -f "$STATE/$f.new" ]; then mv -f "$STATE/$f.new" "$STATE/$f"; else : > "$STATE/$f"; fi
    done
}

read -r mem mem_total <<< "$(mem_info)"
read -r disk disk_total disk_mount <<< "$(disk_info)"
os=$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-Linux}" | tr -d '"\\' | tr -cd '[:print:]' | cut -c1-100)
disk_mount=$(printf '%s' "$disk_mount" | tr -d '"\\' | tr -cd '[:print:]' | cut -c1-100)
services=$(find_services | remember | head -n 60 | awk -F'|' '{printf "%s{\"kind\":\"%s\",\"name\":\"%s\",\"port\":%s,\"ok\":%s}", (NR>1?",":""), $1, $2, ($3==""?"null":$3), ($4==1?"true":"false")}')
json=$(printf '{"os":"%s","uptime":%d,"cores":%d,"cpu":%s,"mem":%s,"mem_total_mb":%d,"disk":%d,"disk_total_gb":%d,"disk_mount":"%s","services":[%s]}' \
    "$os" "$(cut -d. -f1 /proc/uptime)" "$(nproc)" "$(cpu_percent)" "$mem" "$mem_total" "$disk" "$disk_total" "$disk_mount" "$services")

[ "${1:-}" = --print ] && { echo "$json"; exit 0; }
: "${DASH_URL:?}" "${SERVER:?}" "${TOKEN:?}"
# 토큰은 명령줄에 쓰면 다른 계정이 ps 로 볼 수 있으므로 표준 입력으로 넘긴다
printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
    curl -K - -fsS -o /dev/null -m 15 -H 'Content-Type: application/json' --data-binary "$json" "$DASH_URL/api/status?server=$SERVER"
