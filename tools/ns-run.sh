#!/usr/bin/env bash
# 在仅有回环接口 lo 与假网卡 d0 的隔离网络命名空间中执行命令。
# 任何尝试离开回环的流量都会被路由到 d0 并被丢弃（不会离开宿主机），
# 其外发包计数由 d0 TX 精确统计；只要 delta != 0 即以非 0 退出码硬失败。
#
# 注意边界：delta=0 仅代表观察到的隔离网卡 d0 TX 增量为 0，不提供文件系统、
# 宿主机 Unix socket 或本地 DNS 缓存服务隔离；测试不得依赖宿主解析代理。
#
# 用法：./tools/ns-run.sh <命令> [参数...]
# - 默认/本机模式仅使用无特权用户与网络命名空间（unshare -rn），绝不探测或调用 sudo，失败即退出；
# - 仅当显式设置 OHMYNET_NS_RUN_ALLOW_SUDO=1（专用于无特权 userns 受限的 CI Runner）时，
#   才允许使用 sudo -n 以最小可信环境创建隔离网络命名空间，并在配置完成后通过 setpriv
#   一次性降权回非 root UID/GID 后再加载调用方环境执行测试命令；
# - 两种模式均拒绝以 uid 0 执行测试。

set -euo pipefail

TRUSTED_SYSTEM_PATH="/usr/sbin:/sbin:/usr/bin:/bin"

read_tx_packets() {
  local ip_bin=$1
  local awk_bin=$2
  local val
  val=$("${ip_bin}" -s link show dev d0 | "${awk_bin}" '/TX:/{getline; print $2; exit}')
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
  if [ "$#" -lt 4 ]; then
    echo "ERROR: malformed internal ns-run invocation" >&2
    exit 2
  fi
  local mode=$1
  local uid=$2
  local gid=$3
  shift 3

  unset NS_RUN_INNER_MODE

  case "${uid}" in
    ''|*[!0-9]*)
      echo "ERROR: invalid target uid '${uid}'" >&2
      exit 2
      ;;
  esac
  case "${gid}" in
    ''|*[!0-9]*)
      echo "ERROR: invalid target gid '${gid}'" >&2
      exit 2
      ;;
  esac
  if [ "${uid}" -eq 0 ]; then
    echo "ERROR: refusing to execute tests as uid 0 in ${mode} mode" >&2
    exit 1
  fi

  # 引导与收尾全程使用固定可信系统 PATH，绝不把调用方 PATH 暴露给特权父 shell。
  export PATH="${TRUSTED_SYSTEM_PATH}"

  local ip_bin awk_bin env_bin setpriv_bin unshare_bin
  ip_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v ip || true)
  awk_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v awk || true)
  env_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v env || true)
  if [ -z "${ip_bin}" ]; then
    echo "ERROR: ip (iproute2) is required by tools/ns-run.sh" >&2
    exit 127
  fi
  if [ -z "${awk_bin}" ]; then
    echo "ERROR: awk is required by tools/ns-run.sh" >&2
    exit 127
  fi
  if [ -z "${env_bin}" ]; then
    echo "ERROR: env is required by tools/ns-run.sh" >&2
    exit 127
  fi

  local caller_path="" caller_home=""
  local -a child_env=()
  if [ "${mode}" = "userns" ]; then
    if [ "$#" -lt 3 ]; then
      echo "ERROR: malformed userns invocation" >&2
      exit 2
    fi
    caller_path=$1
    caller_home=$2
    shift 2
  elif [ "${mode}" = "rootns" ]; then
    local env_count=$1
    shift
    case "${env_count}" in
      ''|*[!0-9]*)
        echo "ERROR: invalid child env count '${env_count}'" >&2
        exit 2
        ;;
    esac
    if [ "$#" -lt $((env_count + 2)) ]; then
      echo "ERROR: malformed rootns env arguments" >&2
      exit 2
    fi
    local idx
    for ((idx = 0; idx < env_count; idx++)); do
      child_env+=("$1")
      shift
    done
    if [ "${1:-}" != "--" ]; then
      echo "ERROR: missing '--' command separator in rootns mode" >&2
      exit 2
    fi
    shift
  else
    echo "ERROR: unknown inner mode '${mode}'" >&2
    exit 2
  fi

  setup_netns "${ip_bin}"

  local baseline
  baseline=$(read_tx_packets "${ip_bin}" "${awk_bin}")
  echo "LEAK-BASELINE tx_packets=${baseline}"

  local rc=0
  if [ "${mode}" = "userns" ]; then
    unshare_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v unshare || true)
    if [ -z "${unshare_bin}" ]; then
      echo "ERROR: unshare is required by tools/ns-run.sh" >&2
      exit 127
    fi
    local -a user_env=("PATH=${caller_path}")
    if [ -n "${caller_home}" ]; then
      user_env+=("HOME=${caller_home}")
    fi
    set +e
    "${unshare_bin}" --user --map-user="${uid}" --map-group="${gid}" -- \
      "${env_bin}" -- "${user_env[@]}" "$@"
    rc=$?
    set -e
  else
    setpriv_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v setpriv || true)
    if [ -z "${setpriv_bin}" ]; then
      echo "ERROR: setpriv is required to drop privileges in root netns mode" >&2
      exit 127
    fi
    # 一次性降权至调用方非 root UID/GID，调用方环境仅在降权后的子进程中生效。
    set +e
    "${setpriv_bin}" --reuid="${uid}" --regid="${gid}" --init-groups -- \
      "${env_bin}" -i -- "${child_env[@]}" "$@"
    rc=$?
    set -e
  fi

  local after delta
  after=$(read_tx_packets "${ip_bin}" "${awk_bin}")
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

caller_uid=$(id -u)
caller_gid=$(id -g)
if [ "${caller_uid}" -eq 0 ]; then
  echo "ERROR: refusing to execute tests as uid 0; run tools/ns-run.sh as a non-root user" >&2
  exit 1
fi

if ! command -v unshare >/dev/null 2>&1; then
  echo "ERROR: unshare is required by tools/ns-run.sh" >&2
  exit 127
fi

if ! PATH="${PATH}:${TRUSTED_SYSTEM_PATH}" command -v ip >/dev/null 2>&1; then
  echo "ERROR: ip (iproute2) is required by tools/ns-run.sh" >&2
  exit 127
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
script_path="${script_dir}/$(basename -- "$0")"
caller_path=${PATH}
caller_home=${HOME:-}

# 默认/本机路径：仅使用无特权用户与网络命名空间（零 sudo）
if unshare -rn true >/dev/null 2>&1; then
  exec env "NS_RUN_INNER_MODE=userns" \
    unshare -rn bash "${script_path}" --__ns_run_inner__ \
    "userns" "${caller_uid}" "${caller_gid}" "${caller_path}" "${caller_home}" "$@"
fi

# 仅在显式启用 CI 特权回退模式时才允许尝试无交互 sudo；默认/NAS 模式直接失败，绝不探测 sudo。
if [ "${OHMYNET_NS_RUN_ALLOW_SUDO:-0}" != "1" ]; then
  echo "ERROR: unprivileged 'unshare -rn' failed and privileged sudo fallback is disabled by default (set OHMYNET_NS_RUN_ALLOW_SUDO=1 only on dedicated CI runners); refusing to run on host network" >&2
  exit 1
fi

if ! command -v sudo >/dev/null 2>&1; then
  echo "ERROR: OHMYNET_NS_RUN_ALLOW_SUDO=1 was set, but sudo is unavailable; refusing to run on host network" >&2
  exit 1
fi

child_env=("PATH=${caller_path}")
for var in \
  HOME GOPATH GOCACHE GOMODCACHE GOROOT GOTOOLCHAIN CGO_ENABLED \
  HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy ALL_PROXY all_proxy \
  TMPDIR USER LOGNAME PNPM_HOME COREPACK_HOME \
  XDG_CACHE_HOME XDG_CONFIG_HOME XDG_DATA_HOME CI GITHUB_ACTIONS \
  OHMYNET_NS_RUN_HELPER_MODE; do
  if [ -n "${!var+x}" ]; then
    child_env+=("${var}=${!var}")
  fi
done

# 提权阶段严禁使用 sudo -E 或向特权解释器传入调用方环境；
# 通过 /usr/bin/env -i 将特权阶段限制为最小可信环境，调用方环境仅经参数透传至 setpriv 降权后的子进程。
if sudo -n -- /usr/bin/env -i -- "PATH=${TRUSTED_SYSTEM_PATH}" unshare -n true >/dev/null 2>&1; then
  exec sudo -n -- /usr/bin/env -i -- \
    "PATH=${TRUSTED_SYSTEM_PATH}" \
    "NS_RUN_INNER_MODE=rootns" \
    unshare -n /bin/bash "${script_path}" --__ns_run_inner__ \
    "rootns" "${caller_uid}" "${caller_gid}" "${#child_env[@]}" "${child_env[@]}" -- "$@"
fi

echo "ERROR: unable to create isolated network namespace (unprivileged 'unshare -rn' failed and 'sudo -n unshare -n' is unavailable); refusing to run on host network" >&2
exit 1
