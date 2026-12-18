#!/usr/bin/env bash
# 在仅有回环接口 lo 与假网卡 d0 的隔离网络命名空间中执行命令。
# 任何尝试离开回环的流量都会被路由到 d0 并被丢弃（不会离开宿主机），
# 其外发包计数由 d0 TX 精确统计；只要 delta != 0 即以非 0 退出码硬失败。
#
# 注意边界：delta=0 仅代表观察到的隔离网卡 d0 TX 增量为 0，不提供文件系统、
# 宿主机 Unix socket 或本地 DNS 缓存服务隔离；测试不得依赖宿主解析代理。
#
# 用法：./tools/ns-run.sh <命令> [参数...]
# - 先决条件（Linux）：unshare、ip（iproute2）、setsid（util-linux）、GNU coreutils env（支持 --default-signal），
#   以及 rootns 模式下的 setpriv。
# - 定位为非交互测试运行器：每次运行在独立会话与进程组（setsid）中监督执行，
#   保留调用方标准输入（含管道与终端 FD 0，不触发后台进程组 SIGTTIN）；
#   - 默认 userns 模式不经 sudo，除标准流（FD 0/1/2）外同时保留调用方继承的额外 FD（FD 3+）；
#   - 受限 CI rootns 模式（OHMYNET_NS_RUN_ALLOW_SUDO=1）经 sudo 默认 --close-from 策略，仅保证标准流（FD 0/1/2），
#     不放宽 sudo 策略以透传额外 FD；
# - 单调取消状态贯穿探测、启动、等待、TX 校验与私有目录清理；收到 TERM/INT/HUP 时传播至整个子作业组，
#   等待活跃（非僵尸）组长与同组后代在分层协作宽限期内退出（嵌套内层宽限期严格短于外层，确保内层可完成收尾），
#   超时后仅对本次子作业组升级 SIGKILL 并等待活跃成员全部退出，再读取最终 d0 TX 计数与清理私有环境文件；
# - 默认/本机模式仅使用无特权用户与网络命名空间（unshare -rn），绝不探测或调用 sudo，失败即退出；
# - 仅当显式设置 OHMYNET_NS_RUN_ALLOW_SUDO=1（专用于无特权 userns 受限的 CI Runner）时，
#   才允许使用 sudo -n 以最小可信环境创建隔离网络命名空间，并在配置完成后通过 setpriv
#   一次性降权回非 root UID/GID；调用方白名单环境变量（含 *_PROXY）经 0600 仅属主可读的
#   私有临时文件仅在降权后的子进程中加载，绝不进入 sudo/setpriv/env 的命令行参数或诊断日志；
# - 两种模式均拒绝以 uid 0 执行测试。

set -euo pipefail
set +m

TRUSTED_SYSTEM_PATH="/usr/sbin:/sbin:/usr/bin:/bin"
SUP_SETSID_BIN=""
SUP_ENV_BIN=""
SUP_SLEEP_BIN=""
cancel_sig=""
supervised_pid=""
supervised_pgid=""
supervised_pgid_signaled=0

init_supervision_bins() {
  if [ -z "${SUP_SETSID_BIN}" ]; then
    SUP_SETSID_BIN=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v setsid || true)
    if [ -z "${SUP_SETSID_BIN}" ]; then
      echo "ERROR: setsid is required by tools/ns-run.sh" >&2
      exit 127
    fi
  fi
  if [ -z "${SUP_ENV_BIN}" ]; then
    SUP_ENV_BIN=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v env || true)
    if [ -z "${SUP_ENV_BIN}" ]; then
      echo "ERROR: env is required by tools/ns-run.sh" >&2
      exit 127
    fi
  fi
  if [ -z "${SUP_SLEEP_BIN}" ]; then
    SUP_SLEEP_BIN=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v sleep || true)
    if [ -z "${SUP_SLEEP_BIN}" ]; then
      echo "ERROR: sleep is required by tools/ns-run.sh" >&2
      exit 127
    fi
  fi
}

# 以下辅助函数通过全局变量 REPLY 返回结果（避免在已安装 trap 后触发命令替换 $()）。
parse_nesting_depth() {
  local raw="${NS_RUN_DEPTH:-0}"
  case "${raw}" in
    ''|*[!0-9]*)
      REPLY=0
      ;;
    *)
      REPLY=$((10#${raw}))
      ;;
  esac
}

inner_cancel_grace_ms() {
  local depth=$1
  if [ "${depth}" -le 0 ]; then
    REPLY=2000
  elif [ "${depth}" -eq 1 ]; then
    REPLY=800
  else
    REPLY=300
  fi
}

outer_cancel_grace_ms() {
  local depth=$1
  if [ "${depth}" -le 0 ]; then
    REPLY=3200
  elif [ "${depth}" -eq 1 ]; then
    REPLY=1200
  else
    REPLY=500
  fi
}

signal_to_exit_code() {
  case "$1" in
    HUP)  REPLY=129 ;;
    INT)  REPLY=130 ;;
    TERM) REPLY=143 ;;
    *)    REPLY=143 ;;
  esac
}

read_monotonic_ms() {
  local up_s up_cs now_s
  if IFS='. ' read -r up_s up_cs _ < /proc/uptime 2>/dev/null; then
    REPLY=$((10#${up_s} * 1000 + 10#${up_cs} * 10))
    return 0
  fi
  now_s=$(PATH="${TRUSTED_SYSTEM_PATH}" date +%s)
  REPLY=$((now_s * 1000))
}

# is_supervised_leader_alive 直接读取 /proc/<pid>/stat 判断直接子进程是否仍活跃（非 Z 僵尸、非 X 死亡），
# 避免 $(jobs -p) 在 trap 生效期间触发命令替换。
is_supervised_leader_alive() {
  local pid=$1
  local line tail state
  [ -n "${pid}" ] || return 1
  if IFS= read -r line < "/proc/${pid}/stat" 2>/dev/null; then
    tail=${line##*\) }
    state=${tail%% *}
    [ "${state}" != "Z" ] && [ "${state}" != "X" ]
    return $?
  fi
  kill -0 "${pid}" 2>/dev/null
}

# is_supervised_group_active 返回 0 表示进程组 pgid 中至少存在一个活跃（非 Z 僵尸、非 X 死亡）成员；
# 若进程组不存在或仅剩未回收僵尸，则返回 1，避免对已死僵尸无限循环发送 SIGKILL。
is_supervised_group_active() {
  local pgid=$1
  [ -n "${pgid}" ] || return 1
  if ! kill -0 -- "-${pgid}" 2>/dev/null; then
    return 1
  fi
  if [ ! -r /proc/self/stat ]; then
    return 0
  fi
  local stat_file line tail state rest pgrp
  for stat_file in /proc/[0-9]*/stat; do
    IFS= read -r line < "${stat_file}" 2>/dev/null || continue
    tail=${line##*\) }
    state=${tail%% *}
    rest=${tail#* }
    rest=${rest#* }
    pgrp=${rest%% *}
    if [ "${pgrp}" = "${pgid}" ] && [ "${state}" != "Z" ] && [ "${state}" != "X" ]; then
      return 0
    fi
  done
  return 1
}

on_cancel_signal() {
  local sig=$1
  if [ -z "${cancel_sig}" ]; then
    cancel_sig="${sig}"
  fi
  if [ -n "${supervised_pgid}" ]; then
    if kill -s "${sig}" -- "-${supervised_pgid}" 2>/dev/null; then
      supervised_pgid_signaled=1
    elif [ -n "${supervised_pid}" ]; then
      kill -s "${sig}" "${supervised_pid}" 2>/dev/null || true
    fi
  elif [ -n "${supervised_pid}" ]; then
    kill -s "${sig}" "${supervised_pid}" 2>/dev/null || true
  fi
}

# run_supervised 在独立会话与进程组（setsid）中启动目标命令：
# - 使用动态分配 FD 保留调用方 stdin（不覆盖 FD 3+，不触发后台进程组 SIGTTIN）；
# - cancel_sig 全脚本单调记录且永不清空，全程无 $() 命令替换，避免探测/启动/等待交接点丢失取消请求或触发 Bash trap 解析竞态；
# - Phase 1 使用带 0.2s 短心跳的 wait -n -p：快命令零额外延迟，且进入 wait 前瞬间到达的信号无需第二个信号唤醒；
# - Phase 2 区分活跃成员与未回收僵尸，宽限期满后仅对本次作业组升级 SIGKILL 并等待活跃成员全部退出。
run_supervised() {
  local grace_ms=$1
  shift

  supervised_pid=""
  supervised_pgid=""
  supervised_pgid_signaled=0
  trap 'on_cancel_signal TERM' TERM
  trap 'on_cancel_signal INT' INT
  trap 'on_cancel_signal HUP' HUP

  if [ -n "${cancel_sig}" ]; then
    signal_to_exit_code "${cancel_sig}"
    return "${REPLY}"
  fi

  local stdin_fd=""
  if [ -e /proc/self/fd/0 ]; then
    exec {stdin_fd}<&0
  fi

  if [ -n "${cancel_sig}" ]; then
    if [ -n "${stdin_fd}" ]; then
      exec {stdin_fd}<&-
    fi
    signal_to_exit_code "${cancel_sig}"
    return "${REPLY}"
  fi

  if [ -n "${stdin_fd}" ]; then
    (
      exec <&"${stdin_fd}"
      exec {stdin_fd}<&-
      exec "${SUP_SETSID_BIN}" -- "${SUP_ENV_BIN}" --default-signal=INT,QUIT,TERM,HUP -- "$@"
    ) &
    supervised_pid=$!
    supervised_pgid="${supervised_pid}"
    exec {stdin_fd}<&-
  else
    (
      exec "${SUP_SETSID_BIN}" -- "${SUP_ENV_BIN}" --default-signal=INT,QUIT,TERM,HUP -- "$@"
    ) &
    supervised_pid=$!
    supervised_pgid="${supervised_pid}"
  fi

  # 补发在启动窗口（子进程已 fork 至 PID/PGID 刚登记之间）到达的 pending 取消信号。
  if [ -n "${cancel_sig}" ]; then
    on_cancel_signal "${cancel_sig}"
  fi

  local rc=0 wait_rc=0 leader_reaped=0 timer_pid="" done_pid=""
  while [ -z "${cancel_sig}" ] && [ "${leader_reaped}" -eq 0 ]; do
    "${SUP_SLEEP_BIN}" 0.2 </dev/null >/dev/null 2>&1 &
    timer_pid=$!
    done_pid=""
    set +e
    wait -n -p done_pid "${supervised_pid}" "${timer_pid}"
    wait_rc=$?
    set -e
    if [ "${done_pid:-}" = "${supervised_pid}" ]; then
      rc=${wait_rc}
      leader_reaped=1
      kill "${timer_pid}" 2>/dev/null || true
      wait "${timer_pid}" 2>/dev/null || true
      timer_pid=""
      break
    fi
    if [ "${done_pid:-}" != "${timer_pid}" ]; then
      kill "${timer_pid}" 2>/dev/null || true
      wait "${timer_pid}" 2>/dev/null || true
    fi
    timer_pid=""
  done

  # 组长已正常退出但同一作业组内仍有活跃（非僵尸）后代时，继续等待直至活跃成员全部结束或收到取消。
  while [ -z "${cancel_sig}" ] && is_supervised_group_active "${supervised_pgid}"; do
    "${SUP_SLEEP_BIN}" 0.02 </dev/null >/dev/null 2>&1 || true
  done

  if [ -n "${cancel_sig}" ]; then
    if [ "${supervised_pgid_signaled}" -eq 0 ]; then
      on_cancel_signal "${cancel_sig}"
    fi
    local start_ms now_ms kill_sent=0 leader_alive=0 group_active=0
    read_monotonic_ms
    start_ms=${REPLY}
    while true; do
      if [ "${supervised_pgid_signaled}" -eq 0 ] && is_supervised_group_active "${supervised_pgid}"; then
        kill -s "${cancel_sig}" -- "-${supervised_pgid}" 2>/dev/null || true
        supervised_pgid_signaled=1
      fi

      leader_alive=0
      group_active=0
      if [ "${leader_reaped}" -eq 0 ] && is_supervised_leader_alive "${supervised_pid}"; then
        leader_alive=1
      fi
      if is_supervised_group_active "${supervised_pgid}"; then
        group_active=1
      fi

      if [ "${leader_alive}" -eq 0 ] && [ "${group_active}" -eq 0 ]; then
        break
      fi

      read_monotonic_ms
      now_ms=${REPLY}
      if [ $((now_ms - start_ms)) -ge "${grace_ms}" ]; then
        kill -s KILL -- "-${supervised_pgid}" 2>/dev/null || true
        if [ "${leader_alive}" -eq 1 ]; then
          kill -s KILL "${supervised_pid}" 2>/dev/null || true
        fi
        kill_sent=1
      fi

      "${SUP_SLEEP_BIN}" 0.02 </dev/null >/dev/null 2>&1 || true
    done

    if [ "${leader_reaped}" -eq 0 ]; then
      set +e
      wait "${supervised_pid}"
      wait_rc=$?
      set -e
    fi
    if [ "${kill_sent}" -ne 0 ] || [ "${wait_rc}" -eq 0 ]; then
      signal_to_exit_code "${cancel_sig}"
      rc=${REPLY}
    else
      rc=${wait_rc}
    fi
  fi

  supervised_pid=""
  supervised_pgid=""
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
    NS_RUN_DEPTH|OHMYNET_NS_RUN_ALLOW_SUDO|OHMYNET_NS_RUN_HELPER_MODE|OHMYNET_NS_RUN_HELPER_NONCE)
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

  init_supervision_bins

  local cur_depth next_depth inner_grace inner_script_path=""
  parse_nesting_depth
  cur_depth=${REPLY}
  next_depth=$((cur_depth + 1))
  inner_cancel_grace_ms "${cur_depth}"
  inner_grace=${REPLY}

  if [ "${mode}" = "userns" ]; then
    unshare_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v unshare || true)
    if [ -z "${unshare_bin}" ]; then
      echo "ERROR: unshare is required by tools/ns-run.sh" >&2
      exit 127
    fi
  else
    setpriv_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v setpriv || true)
    if [ -z "${setpriv_bin}" ]; then
      echo "ERROR: setpriv is required to drop privileges in root netns mode" >&2
      exit 127
    fi
    inner_script_path=$(resolve_script_path)
  fi

  setup_netns "${ip_bin}"

  local baseline
  baseline=$(read_tx_packets "${ip_bin}" "${awk_bin}")
  echo "LEAK-BASELINE tx_packets=${baseline}"

  trap 'on_cancel_signal TERM' TERM
  trap 'on_cancel_signal INT' INT
  trap 'on_cancel_signal HUP' HUP

  local rc=0
  if [ -n "${cancel_sig}" ]; then
    signal_to_exit_code "${cancel_sig}"
    rc=${REPLY}
  elif [ "${mode}" = "userns" ]; then
    local -a user_env=("PATH=${caller_path}" "NS_RUN_DEPTH=${next_depth}")
    if [ -n "${caller_home}" ]; then
      user_env+=("HOME=${caller_home}")
    fi
    run_supervised "${inner_grace}" "${unshare_bin}" --user --map-user="${uid}" --map-group="${gid}" -- \
      "${env_bin}" -- "${user_env[@]}" "$@" || rc=$?
  else
    # 一次性降权至调用方非 root UID/GID，降权后以最小环境启动内部加载入口再从 0600 私有文件加载白名单环境；
    # 特权父进程不读取该文件，且任何环境变量值（含 *_PROXY）绝不进入命令行参数。
    run_supervised "${inner_grace}" "${setpriv_bin}" --reuid="${uid}" --regid="${gid}" --init-groups -- \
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

  if [ -n "${cancel_sig}" ]; then
    trap - "${cancel_sig}"
    kill -s "${cancel_sig}" "$$"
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

if ! PATH="${PATH}:${TRUSTED_SYSTEM_PATH}" command -v setsid >/dev/null 2>&1; then
  echo "ERROR: setsid is required by tools/ns-run.sh" >&2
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

init_supervision_bins
parse_nesting_depth
cur_depth=${REPLY}
next_depth=$((cur_depth + 1))
inner_cancel_grace_ms "${cur_depth}"
probe_grace=${REPLY}
outer_cancel_grace_ms "${cur_depth}"
outer_grace=${REPLY}

env_dir=""
cleanup_env_dir() {
  if [ -n "${env_dir}" ]; then
    rm -rf -- "${env_dir}" 2>/dev/null || true
    env_dir=""
  fi
}
trap cleanup_env_dir EXIT
trap 'on_cancel_signal TERM' TERM
trap 'on_cancel_signal INT' INT
trap 'on_cancel_signal HUP' HUP

# 提权阶段严禁使用 sudo -E、严禁将代理或环境变量值写入命令行 argv，亦不向特权解释器传入调用方环境；
# 白名单环境变量以 NUL 分隔写入 0600 仅属主可读的私有文件，由 setpriv 降权后的子进程读取后立即销毁。
probe_rc=0
run_supervised "${probe_grace}" sudo -n -- /usr/bin/env -i -- "PATH=${TRUSTED_SYSTEM_PATH}" unshare -n true >/dev/null 2>&1 || probe_rc=$?
if [ -n "${cancel_sig}" ]; then
  cleanup_env_dir
  trap - "${cancel_sig}" EXIT
  kill -s "${cancel_sig}" "$$"
fi
if [ "${probe_rc}" -eq 0 ]; then
  env_dir=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/ohmynet-ns-run.XXXXXX")
  env_file="${env_dir}/child.env"
  if [ -n "${cancel_sig}" ]; then
    cleanup_env_dir
    trap - "${cancel_sig}" EXIT
    kill -s "${cancel_sig}" "$$"
  fi
  (
    umask 077
    {
      printf 'PATH=%s\0' "${caller_path}"
      printf 'NS_RUN_DEPTH=%s\0' "${next_depth}"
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
  if [ -n "${cancel_sig}" ]; then
    cleanup_env_dir
    trap - "${cancel_sig}" EXIT
    kill -s "${cancel_sig}" "$$"
  fi

  rc=0
  if [ "${cur_depth}" -gt 0 ]; then
    run_supervised "${outer_grace}" sudo -n -- /usr/bin/env -i -- \
      "PATH=${TRUSTED_SYSTEM_PATH}" \
      "NS_RUN_INNER_MODE=rootns" \
      "NS_RUN_DEPTH=${cur_depth}" \
      unshare -n /bin/bash "${script_path}" --__ns_run_inner__ \
      "rootns" "${caller_uid}" "${caller_gid}" "${env_file}" -- "$@" || rc=$?
  else
    run_supervised "${outer_grace}" sudo -n -- /usr/bin/env -i -- \
      "PATH=${TRUSTED_SYSTEM_PATH}" \
      "NS_RUN_INNER_MODE=rootns" \
      unshare -n /bin/bash "${script_path}" --__ns_run_inner__ \
      "rootns" "${caller_uid}" "${caller_gid}" "${env_file}" -- "$@" || rc=$?
  fi
  cleanup_env_dir
  if [ -n "${cancel_sig}" ]; then
    trap - "${cancel_sig}" EXIT
    kill -s "${cancel_sig}" "$$"
  fi
  exit "${rc}"
fi

echo "ERROR: unable to create isolated network namespace (unprivileged 'unshare -rn' failed and 'sudo -n unshare -n' is unavailable); refusing to run on host network" >&2
exit 1
