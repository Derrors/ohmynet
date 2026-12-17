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
#   一次性降权回非 root UID/GID；调用方白名单环境变量（含 *_PROXY）经 0600 仅属主可读的
#   私有临时文件仅在降权后的子进程中加载，绝不进入 sudo/setpriv/env 的命令行参数或诊断日志；
# - 两种模式均拒绝以 uid 0 执行测试。

set -euo pipefail

TRUSTED_SYSTEM_PATH="/usr/sbin:/sbin:/usr/bin:/bin"
supervised_pid=""
supervised_pgid=""
supervised_cancel_sig=""

forward_supervised_signal() {
  local sig=$1
  supervised_cancel_sig="${sig}"
  if [ -n "${supervised_pgid}" ]; then
    kill -s "${sig}" -- "-${supervised_pgid}" 2>/dev/null || \
      kill -s "${sig}" "${supervised_pid}" 2>/dev/null || true
  elif [ -n "${supervised_pid}" ]; then
    kill -s "${sig}" "${supervised_pid}" 2>/dev/null || true
  fi
}

# run_supervised 在独立子进程组中启动目标命令并保留调用方标准输入，
# 收到 TERM/INT/HUP 时仅向本次启动的子进程组转发终止信号并等待完全回收。
run_supervised() {
  supervised_pid=""
  supervised_pgid=""
  supervised_cancel_sig=""
  trap 'forward_supervised_signal TERM' TERM
  trap 'forward_supervised_signal INT' INT
  trap 'forward_supervised_signal HUP' HUP

  exec 3<&0
  set -m
  "$@" <&3 3<&- &
  supervised_pid=$!
  supervised_pgid="${supervised_pid}"
  set +m
  exec 3<&-

  local rc=0 wait_rc=0
  while true; do
    set +e
    wait "${supervised_pid}"
    wait_rc=$?
    set -e
    if [ -n "${supervised_cancel_sig}" ] && kill -0 "${supervised_pid}" 2>/dev/null; then
      continue
    fi
    rc=${wait_rc}
    break
  done
  if [ -n "${supervised_cancel_sig}" ] && [ -n "${supervised_pgid}" ]; then
    kill -s "${supervised_cancel_sig}" -- "-${supervised_pgid}" 2>/dev/null || true
  fi
  supervised_pid=""
  supervised_pgid=""
  trap - TERM INT HUP
  return "${rc}"
}

resolve_script_path() {
  local self_dir self_base
  self_dir=$(cd -- "$(PATH="${TRUSTED_SYSTEM_PATH}" dirname -- "$0")" && pwd)
  self_base=$(PATH="${TRUSTED_SYSTEM_PATH}" basename -- "$0")
  printf '%s/%s\n' "${self_dir}" "${self_base}"
}

is_allowed_child_env_key() {
  case "$1" in
    PATH|HOME|GOPATH|GOCACHE|GOMODCACHE|GOROOT|GOTOOLCHAIN|CGO_ENABLED|\
    HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy|ALL_PROXY|all_proxy|\
    TMPDIR|USER|LOGNAME|PNPM_HOME|COREPACK_HOME|\
    XDG_CACHE_HOME|XDG_CONFIG_HOME|XDG_DATA_HOME|CI|GITHUB_ACTIONS|\
    OHMYNET_NS_RUN_ALLOW_SUDO|OHMYNET_NS_RUN_HELPER_MODE|OHMYNET_NS_RUN_HELPER_NONCE)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

exec_child() {
  unset NS_RUN_INNER_MODE
  if [ "$#" -lt 3 ]; then
    echo "ERROR: malformed internal ns-run child invocation" >&2
    exit 2
  fi
  local env_file=$1
  shift
  if [ "${1:-}" != "--" ]; then
    echo "ERROR: missing '--' command separator in child invocation" >&2
    exit 2
  fi
  shift
  if [ "$#" -eq 0 ]; then
    echo "ERROR: missing command in child invocation" >&2
    exit 2
  fi

  local cur_uid
  cur_uid=$(PATH="${TRUSTED_SYSTEM_PATH}" id -u)
  if [ "${cur_uid}" -eq 0 ]; then
    echo "ERROR: refusing to load child environment as uid 0" >&2
    exit 1
  fi

  if [ -L "${env_file}" ] || [ ! -f "${env_file}" ] || [ ! -O "${env_file}" ]; then
    echo "ERROR: invalid or unowned child environment file" >&2
    exit 1
  fi

  local rm_bin
  rm_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v rm || true)

  local entry key val
  while IFS= read -r -d '' entry; do
    case "${entry}" in
      *=*) ;;
      *)
        echo "ERROR: malformed child environment entry" >&2
        exit 2
        ;;
    esac
    key=${entry%%=*}
    val=${entry#*=}
    if ! is_allowed_child_env_key "${key}"; then
      echo "ERROR: disallowed child environment key '${key}'" >&2
      exit 2
    fi
    export "${key}=${val}"
  done < "${env_file}"

  if [ -n "${rm_bin}" ]; then
    "${rm_bin}" -f -- "${env_file}" 2>/dev/null || true
  fi
  hash -r
  exec "$@"
}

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

  local caller_path="" caller_home="" env_file=""
  if [ "${mode}" = "userns" ]; then
    if [ "$#" -lt 3 ]; then
      echo "ERROR: malformed userns invocation" >&2
      exit 2
    fi
    caller_path=$1
    caller_home=$2
    shift 2
  elif [ "${mode}" = "rootns" ]; then
    if [ "$#" -lt 3 ]; then
      echo "ERROR: malformed rootns invocation" >&2
      exit 2
    fi
    env_file=$1
    shift
    if [ "${1:-}" != "--" ]; then
      echo "ERROR: missing '--' command separator in rootns mode" >&2
      exit 2
    fi
    shift
    if [ "$#" -eq 0 ]; then
      echo "ERROR: missing command in rootns mode" >&2
      exit 2
    fi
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
    run_supervised "${unshare_bin}" --user --map-user="${uid}" --map-group="${gid}" -- \
      "${env_bin}" -- "${user_env[@]}" "$@" || rc=$?
  else
    setpriv_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v setpriv || true)
    if [ -z "${setpriv_bin}" ]; then
      echo "ERROR: setpriv is required to drop privileges in root netns mode" >&2
      exit 127
    fi
    local inner_script_path
    inner_script_path=$(resolve_script_path)
    # 一次性降权至调用方非 root UID/GID，降权后以最小环境启动内部加载入口再从 0600 私有文件加载白名单环境；
    # 特权父进程不读取该文件，且任何环境变量值（含 *_PROXY）绝不进入命令行参数。
    run_supervised "${setpriv_bin}" --reuid="${uid}" --regid="${gid}" --init-groups -- \
      "${env_bin}" -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash "${inner_script_path}" --__ns_run_exec_child__ "${env_file}" -- "$@" || rc=$?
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

  if [ -n "${supervised_cancel_sig}" ]; then
    trap - "${supervised_cancel_sig}"
    kill -s "${supervised_cancel_sig}" "$$"
  fi
  exit "${rc}"
}

if [ "${1:-}" = "--__ns_run_exec_child__" ] && [ "${NS_RUN_INNER_MODE:-}" = "exec_child" ]; then
  shift
  exec_child "$@"
fi

if [ "${1:-}" = "--__ns_run_inner__" ] && { [ "${NS_RUN_INNER_MODE:-}" = "userns" ] || [ "${NS_RUN_INNER_MODE:-}" = "rootns" ]; }; then
  shift
  run_inner "$@"
fi

case "${1:-}" in
  --__ns_run_*)
    echo "ERROR: internal ns-run.sh helper entrypoint '$1' cannot be invoked directly" >&2
    exit 2
    ;;
esac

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

script_path=$(resolve_script_path)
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

env_dir=""
cleanup_env_dir() {
  if [ -n "${env_dir}" ]; then
    rm -rf -- "${env_dir}" 2>/dev/null || true
    env_dir=""
  fi
}
trap cleanup_env_dir EXIT
trap 'cleanup_env_dir; trap - TERM EXIT; kill -s TERM "$$"' TERM
trap 'cleanup_env_dir; trap - INT EXIT; kill -s INT "$$"' INT
trap 'cleanup_env_dir; trap - HUP EXIT; kill -s HUP "$$"' HUP

# 提权阶段严禁使用 sudo -E、严禁将代理或环境变量值写入命令行 argv，亦不向特权解释器传入调用方环境；
# 白名单环境变量以 NUL 分隔写入 0600 仅属主可读的私有文件，由 setpriv 降权后的子进程读取后立即销毁。
if sudo -n -- /usr/bin/env -i -- "PATH=${TRUSTED_SYSTEM_PATH}" unshare -n true >/dev/null 2>&1; then
  env_dir=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/ohmynet-ns-run.XXXXXX")
  env_file="${env_dir}/child.env"
  (
    umask 077
    {
      printf 'PATH=%s\0' "${caller_path}"
      for var in \
        HOME GOPATH GOCACHE GOMODCACHE GOROOT GOTOOLCHAIN CGO_ENABLED \
        HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy ALL_PROXY all_proxy \
        TMPDIR USER LOGNAME PNPM_HOME COREPACK_HOME \
        XDG_CACHE_HOME XDG_CONFIG_HOME XDG_DATA_HOME CI GITHUB_ACTIONS \
        OHMYNET_NS_RUN_ALLOW_SUDO OHMYNET_NS_RUN_HELPER_MODE OHMYNET_NS_RUN_HELPER_NONCE; do
        if [ -n "${!var+x}" ]; then
          printf '%s=%s\0' "${var}" "${!var}"
        fi
      done
    } > "${env_file}"
  )

  rc=0
  run_supervised sudo -n -- /usr/bin/env -i -- \
    "PATH=${TRUSTED_SYSTEM_PATH}" \
    "NS_RUN_INNER_MODE=rootns" \
    unshare -n /bin/bash "${script_path}" --__ns_run_inner__ \
    "rootns" "${caller_uid}" "${caller_gid}" "${env_file}" -- "$@" || rc=$?
  cleanup_env_dir
  if [ -n "${supervised_cancel_sig}" ]; then
    trap - "${supervised_cancel_sig}" EXIT
    kill -s "${supervised_cancel_sig}" "$$"
  fi
  exit "${rc}"
fi

echo "ERROR: unable to create isolated network namespace (unprivileged 'unshare -rn' failed and 'sudo -n unshare -n' is unavailable); refusing to run on host network" >&2
exit 1
