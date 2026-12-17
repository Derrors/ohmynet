#!/usr/bin/env bash
# 在仅有回环接口 lo 与假网卡 d0 的隔离网络命名空间中执行命令。
# 任何尝试离开回环的流量都会被路由到 d0 并被丢弃（不会离开宿主机），
# 其外发包计数由 d0 TX 精确统计；只要 delta != 0 即以非 0 退出码硬失败。
#
# 用法：./tools/ns-run.sh <命令> [参数...]
# - 优先使用无特权用户与网络命名空间（unshare -rn），本机开发路径零 sudo；
# - 当无特权 userns 被内核/AppArmor 限制且支持无交互 sudo -n unshare -n（如 CI Runner）时，
#   在隔离网络命名空间配置完成后强制通过 setpriv 降权回调用方非 root UID/GID 执行。

set -euo pipefail

read_tx_packets() {
  local ip_bin=$1
  local val
  val=$("${ip_bin}" -s link show dev d0 | awk '/TX:/{getline; print $2; exit}')
  case "${val}" in
    ''|*[!0-9]*)
      echo "ERROR: failed to read d0 TX packet counter (got: '${val}')" >&2
      return 1
      ;;
  esac
  printf '%s\n' "${val}"
}

setup_netns() {
  local ip_bin=$1
  local key addr addr6

  "${ip_bin}" link set lo up
  "${ip_bin}" link add d0 type dummy
  "${ip_bin}" link set d0 multicast off
  "${ip_bin}" link set d0 addrgenmode none

  # 禁用 d0 上的内核自发 IPv6 路由请求 / DAD / MLD，确保无固定 sleep 且计数不漂移
  for key in \
    autoconf \
    accept_ra \
    router_solicitations \
    accept_dad \
    dad_transmits \
    mldv1_unsolicited_report_interval \
    mldv2_unsolicited_report_interval; do
    if [ -w "/proc/sys/net/ipv6/conf/d0/${key}" ]; then
      printf '0' > "/proc/sys/net/ipv6/conf/d0/${key}"
    fi
  done

  "${ip_bin}" link set d0 up

  # 挂载测试数据常用的文档/内网出口源地址，使绑定测试能成功 bind 并在外发时被 d0 精确计数
  for addr in \
    192.0.2.10/24 \
    192.168.1.10/24 \
    192.168.1.50/24 \
    198.51.100.10/24 \
    203.0.113.10/24; do
    "${ip_bin}" addr add "${addr}" dev d0
  done

  for addr6 in \
    2001:db8::10/64 \
    2001:db8:1::10/64 \
    2001:db8:1::1/64; do
    "${ip_bin}" -6 addr add "${addr6}" dev d0 nodad
  done

  "${ip_bin}" route add default dev d0
  "${ip_bin}" -6 route add default dev d0
}

run_inner() {
  local mode=$1
  local uid=$2
  local gid=$3
  local caller_path=$4
  local caller_home=$5
  shift 5

  unset NS_RUN_INNER_MODE

  local admin_path ip_bin setpriv_bin unshare_bin
  admin_path="/usr/sbin:/sbin:/usr/bin:/bin:${caller_path}"
  ip_bin=$(PATH="${admin_path}" command -v ip || true)
  if [ -z "${ip_bin}" ]; then
    echo "ERROR: ip (iproute2) is required by tools/ns-run.sh" >&2
    exit 127
  fi

  setup_netns "${ip_bin}"

  local baseline
  baseline=$(read_tx_packets "${ip_bin}")
  echo "LEAK-BASELINE tx_packets=${baseline}"

  local rc=0
  if [ "${mode}" = "userns" ]; then
    unshare_bin=$(PATH="${admin_path}" command -v unshare || true)
    if [ -z "${unshare_bin}" ]; then
      echo "ERROR: unshare is required by tools/ns-run.sh" >&2
      exit 127
    fi
    export PATH="${caller_path}"
    if [ -n "${caller_home}" ]; then
      export HOME="${caller_home}"
    fi
    set +e
    "${unshare_bin}" --user --map-user="${uid}" --map-group="${gid}" -- "$@"
    rc=$?
    set -e
  elif [ "${mode}" = "rootns" ]; then
    setpriv_bin=$(PATH="${admin_path}" command -v setpriv || true)
    if [ -z "${setpriv_bin}" ]; then
      echo "ERROR: setpriv is required to drop privileges in root netns mode" >&2
      exit 127
    fi
    if [ "${uid}" -eq 0 ]; then
      echo "ERROR: refusing to execute tests as uid 0 in sudo netns fallback mode" >&2
      exit 1
    fi
    export PATH="${caller_path}"
    if [ -n "${caller_home}" ]; then
      export HOME="${caller_home}"
    fi
    set +e
    "${setpriv_bin}" --reuid="${uid}" --regid="${gid}" --init-groups -- "$@"
    rc=$?
    set -e
  else
    echo "ERROR: unknown inner mode '${mode}'" >&2
    exit 2
  fi

  local after delta
  after=$(read_tx_packets "${ip_bin}")
  delta=$((after - baseline))
  echo "LEAK-AFTER tx_packets=${after} delta=${delta}"

  if [ "${delta}" -ne 0 ]; then
    echo "ERROR: network leak detected on d0: ${delta} outbound packet(s) transmitted (baseline=${baseline}, after=${after})" >&2
    if [ "${rc}" -eq 0 ]; then
      exit 1
    fi
    exit "${rc}"
  fi

  exit "${rc}"
}

if [ "${1:-}" = "--__ns_run_inner__" ] && [ -n "${NS_RUN_INNER_MODE:-}" ]; then
  shift
  run_inner "$@"
fi

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <command> [args...]" >&2
  exit 2
fi

if ! command -v unshare >/dev/null 2>&1; then
  echo "ERROR: unshare is required by tools/ns-run.sh" >&2
  exit 127
fi

if ! PATH="${PATH}:/usr/sbin:/sbin" command -v ip >/dev/null 2>&1; then
  echo "ERROR: ip (iproute2) is required by tools/ns-run.sh" >&2
  exit 127
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
script_path="${script_dir}/$(basename -- "$0")"
caller_uid=$(id -u)
caller_gid=$(id -g)
caller_path=${PATH}
caller_home=${HOME:-}

# 首选无特权用户与网络命名空间（本机路径零 sudo）
if unshare -rn true >/dev/null 2>&1; then
  exec env "NS_RUN_INNER_MODE=userns" \
    unshare -rn bash "${script_path}" --__ns_run_inner__ \
    "userns" "${caller_uid}" "${caller_gid}" "${caller_path}" "${caller_home}" "$@"
fi

# 回退：当无特权 userns 被内核/AppArmor 限制（如 GitHub Actions Ubuntu 24.04）时，
# 使用无交互 sudo -n unshare -n 配置隔离网络命名空间，并在 run_inner 中经 setpriv 降权回非 root
if command -v sudo >/dev/null 2>&1 && sudo -n unshare -n true >/dev/null 2>&1; then
  if sudo -n -E unshare -n true >/dev/null 2>&1; then
    exec sudo -n -E unshare -n env "NS_RUN_INNER_MODE=rootns" \
      bash "${script_path}" --__ns_run_inner__ \
      "rootns" "${caller_uid}" "${caller_gid}" "${caller_path}" "${caller_home}" "$@"
  fi

  env_args=(
    "NS_RUN_INNER_MODE=rootns"
    "PATH=${caller_path}"
  )
  for var in \
    HOME GOPATH GOCACHE GOMODCACHE GOROOT GOTOOLCHAIN CGO_ENABLED \
    HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy ALL_PROXY all_proxy \
    TMPDIR USER LOGNAME PNPM_HOME COREPACK_HOME \
    XDG_CACHE_HOME XDG_CONFIG_HOME XDG_DATA_HOME CI GITHUB_ACTIONS; do
    if [ -n "${!var+x}" ]; then
      env_args+=("${var}=${!var}")
    fi
  done

  exec sudo -n unshare -n env "${env_args[@]}" \
    bash "${script_path}" --__ns_run_inner__ \
    "rootns" "${caller_uid}" "${caller_gid}" "${caller_path}" "${caller_home}" "$@"
fi

echo "ERROR: unable to create isolated network namespace (unprivileged 'unshare -rn' failed and 'sudo -n unshare -n' is unavailable); refusing to run on host network" >&2
exit 1
