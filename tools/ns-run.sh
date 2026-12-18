#!/usr/bin/env bash
# 在仅有回环接口 lo 与假网卡 d0 的隔离网络命名空间中执行命令。
# 任何尝试离开回环的流量都会被路由到 d0 并被丢弃（不会离开宿主机），
# 其外发包计数由 d0 TX 精确统计；只要 delta != 0 即以非 0 退出码硬失败。
#
# 注意边界：delta=0 仅代表观察到的隔离网卡 d0 TX 增量为 0，不提供文件系统、
# 宿主机 Unix socket 或本地 DNS 缓存服务隔离；测试不得依赖宿主解析代理。
#
# 用法：./tools/ns-run.sh <命令> [参数...]
# - 先决条件（Linux）：unshare、ip（iproute2）、python3（仅用标准库，提供 PR_SET_CHILD_SUBREAPER、
#   自管道信号唤醒与 waitpid(-1) 原子收尾），以及 rootns 模式下的 setpriv。
# - 定位为非交互测试运行器：每次运行在独立会话与进程组（os.setsid）及内核子进程收割器
#   （PR_SET_CHILD_SUBREAPER）下监督执行，保留调用方标准输入（含管道与终端 FD 0，不触发后台进程组 SIGTTIN）；
#   - 默认 userns 模式不经 sudo，除标准流（FD 0/1/2）外同时保留调用方继承的额外 FD（FD 3+）；
#   - 受限 CI rootns 模式（OHMYNET_NS_RUN_ALLOW_SUDO=1）经 sudo 默认 --close-from 策略，仅保证标准流（FD 0/1/2），
#     不放宽 sudo 策略以透传额外 FD；
# - 嵌套深度契约：支持深度 0..2（最多 2 层嵌套 / 共 3 层，覆盖外层隔离跑测试套件及内部双层测试），
#   超过最大支持深度（>2）在创建命名空间或启动任何负载前即显式拒绝退出（退出码 2）；
#   受支持的嵌套层通过仅属主可访问（0700）的会话状态目录标记（NS_RUN_SESSION_DIR）提供可观察的完成信号，
#   外层结合内核 PR_SET_CHILD_SUBREAPER 与 waitpid(-1)==ECHILD 原子等待整棵作业树结束，不靠多档时间表推定收尾；
# - 单调取消状态贯穿探测、启动、等待、TX 校验与私有目录清理；收到 TERM/INT/HUP 时传播至子作业组，
#   给予 2s 协作宽限期（如检测到更深层受支持的子 runner 正在收尾，则等待其完成标记清除或安全兜底上限），
#   超时后仅对本次子作业组及仍归属本收割器的后代升级 SIGKILL 并回收到 ECHILD，再校验最终 d0 TX 计数；
# - 默认/本机模式仅使用无特权用户与网络命名空间（unshare -rn），绝不探测或调用 sudo，失败即退出；
# - 仅当显式设置 OHMYNET_NS_RUN_ALLOW_SUDO=1（专用于无特权 userns 受限的 CI Runner）时，
#   才允许使用 sudo -n 以最小可信环境创建隔离网络命名空间，并在配置完成后通过 setpriv
#   一次性降权回非 root UID/GID；调用方白名单环境变量（含 *_PROXY）经 0600 仅属主可读的
#   私有临时文件仅在降权后的子进程中加载，绝不进入 sudo/setpriv/env 的命令行参数或诊断日志；
# - 两种模式均拒绝以 uid 0 执行测试。

set -euo pipefail
set +m

TRUSTED_SYSTEM_PATH="/usr/sbin:/sbin:/usr/bin:/bin"
MAX_NESTING_DEPTH=2

read -r -d '' SUPERVISOR_PY <<'__NS_RUN_SUPERVISOR_PY__' || true
import ctypes
import errno
import os
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

TRUSTED_PATH = "/usr/sbin:/sbin:/usr/bin:/bin"
MAX_DEPTH = 2
GRACE_SEC = 2.0
ROOTNS_WRAPPER_GRACE_SEC = 3.5
NESTED_BACKSTOP_SEC = 8.0
PR_SET_CHILD_SUBREAPER = 36

ALLOWED_CHILD_ENV_KEYS = (
    "HOME", "GOPATH", "GOCACHE", "GOMODCACHE", "GOROOT", "GOTOOLCHAIN", "CGO_ENABLED",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "ALL_PROXY", "all_proxy",
    "TMPDIR", "USER", "LOGNAME", "PNPM_HOME", "COREPACK_HOME",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "CI", "GITHUB_ACTIONS",
    "OHMYNET_NS_RUN_ALLOW_SUDO", "OHMYNET_NS_RUN_HELPER_MODE", "OHMYNET_NS_RUN_HELPER_NONCE",
)

MY_TOKEN = f"{os.getpid()}-{os.urandom(4).hex()}"

sig_r, sig_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
cancel_sig = 0


def _on_signal(signum, _frame):
    global cancel_sig
    if signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP) and cancel_sig == 0:
        cancel_sig = signum


for _sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGCHLD):
    signal.signal(_sig, _on_signal)
signal.set_wakeup_fd(sig_w, warn_on_full_buffer=False)


def enable_subreaper():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        sys.stderr.write(f"ERROR: prctl(PR_SET_CHILD_SUBREAPER) failed: errno={err}\n")
        sys.exit(1)


def drain_wakeup():
    global cancel_sig
    saw_chld = False
    while True:
        try:
            data = os.read(sig_r, 64)
        except BlockingIOError:
            break
        except InterruptedError:
            continue
        if not data:
            break
        for b in data:
            if b in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP) and cancel_sig == 0:
                cancel_sig = b
            elif b == signal.SIGCHLD:
                saw_chld = True
    return saw_chld


def validate_session_dir(path, expected_uid):
    if not path:
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return (
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == expected_uid
        and (st.st_mode & 0o777) == 0o700
    )


def create_marker(session_dir, ancestors):
    if not session_dir:
        return ""
    path = os.path.join(session_dir, f"runner.{os.getpid()}.{MY_TOKEN}.running")
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (ancestors + "\n").encode("ascii", errors="ignore"))
    finally:
        os.close(fd)
    return path


def remove_file_quiet(path):
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def is_pid_zombie(pid):
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="ignore") as f:
            raw = f.read()
        idx = raw.rfind(") ")
        if idx >= 0 and idx + 2 < len(raw):
            return raw[idx + 2] in ("Z", "X")
    except OSError:
        return True
    return False


def has_active_descendant_runner(session_dir, owner_token, expected_uid):
    if not owner_token or not validate_session_dir(session_dir, expected_uid):
        return False
    try:
        names = os.listdir(session_dir)
    except OSError:
        return False
    for name in names:
        if not name.startswith("runner.") or not name.endswith(".running"):
            continue
        parts = name.split(".")
        if len(parts) < 4 or not parts[1].isdigit():
            continue
        pid = int(parts[1])
        if pid <= 1 or pid == os.getpid():
            continue
        full = os.path.join(session_dir, name)
        try:
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != expected_uid:
                continue
            with open(full, "r", encoding="ascii", errors="ignore") as f:
                anc = f.read().strip().split(",")
        except OSError:
            continue
        if owner_token not in anc:
            continue
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            return True
        if not is_pid_zombie(pid):
            return True
    return False


def peek_session_info_from_env_file(env_file, expected_uid):
    try:
        st = os.lstat(env_file)
    except OSError:
        return "", ""
    if not stat.S_ISREG(st.st_mode) or st.st_uid != expected_uid:
        return "", ""
    try:
        with open(env_file, "rb") as f:
            raw = f.read()
    except OSError:
        return "", ""
    sdir = ""
    anc_tok = ""
    for entry in raw.split(b"\x00"):
        if entry.startswith(b"NS_RUN_SESSION_DIR="):
            cand = entry[len(b"NS_RUN_SESSION_DIR="):].decode("utf-8", errors="surrogateescape")
            if validate_session_dir(cand, expected_uid):
                sdir = cand
        elif entry.startswith(b"NS_RUN_ANCESTORS="):
            toks = entry[len(b"NS_RUN_ANCESTORS="):].decode("ascii", errors="ignore").split(",")
            if toks and toks[-1]:
                anc_tok = toks[-1]
    return sdir, anc_tok


def list_direct_children():
    pids = []
    try:
        with open(f"/proc/self/task/{os.getpid()}/children", "r", encoding="ascii") as f:
            for tok in f.read().split():
                if tok.isdigit():
                    pids.append(int(tok))
    except OSError:
        pass
    return pids


def decode_wait_status(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def reraise_cancel():
    sig = cancel_sig
    signal.set_wakeup_fd(-1)
    signal.signal(sig, signal.SIG_DFL)
    os.kill(os.getpid(), sig)
    sys.exit(128 + sig)


def read_tx_packets(ip_bin):
    p = subprocess.run(
        [ip_bin, "-s", "link", "show", "dev", "d0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        close_fds=True,
    )
    if p.returncode != 0:
        sys.stderr.write(f"ERROR: failed to read d0 TX packet counter (rc={p.returncode}): {p.stderr}\n")
        return None
    lines = p.stdout.splitlines()
    for idx, line in enumerate(lines):
        if "TX:" in line and idx + 1 < len(lines):
            fields = lines[idx + 1].split()
            if len(fields) >= 2 and fields[1].isdigit():
                return int(fields[1])
    sys.stderr.write("ERROR: failed to parse d0 TX packet counter\n")
    return None


def supervise_one(cmd, child_env, grace_sec, session_dir, owner_token, expected_uid, quiet_io=False):
    drain_wakeup()
    if cancel_sig != 0:
        return 128 + cancel_sig

    exec_r, exec_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(exec_r)
            os.close(sig_r)
            os.close(sig_w)
            signal.set_wakeup_fd(-1)
            for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD):
                signal.signal(s, signal.SIG_DFL)
            os.setsid()
            if quiet_io:
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, 1)
                os.dup2(devnull, 2)
                if devnull > 2:
                    os.close(devnull)
            os.execvpe(cmd[0], cmd, child_env)
        except BaseException as exc:
            try:
                sys.stderr.write(f"ERROR: exec {cmd[0]} failed: {exc}\n")
                sys.stderr.flush()
            except BaseException:
                pass
            try:
                os.write(exec_w, b"E")
            except OSError:
                pass
            os._exit(127)

    os.close(exec_w)
    # 等待子进程完成 os.setsid() 与 os.execvpe()（CLOEXEC 关闭 exec_w），确保 PGID==pid 已就绪。
    while True:
        try:
            os.read(exec_r, 1)
            break
        except InterruptedError:
            continue
    os.close(exec_r)

    leader_reaped = False
    leader_rc = 0
    cancel_forwarded = False
    cancel_first_seen = 0.0
    grace_start = 0.0
    kill_sent = False

    while True:
        # 1. 先完整收取所有已退出的直接子进程与内核重挂载的后代；仅在 ECHILD 时整棵子树完全结束。
        all_gone = False
        while True:
            try:
                wpid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                all_gone = True
                break
            except InterruptedError:
                continue
            if wpid == 0:
                break
            if wpid == pid:
                leader_reaped = True
                leader_rc = decode_wait_status(status)

        if all_gone:
            break

        # 2. 读取自管道信号通知；若期间有 SIGCHLD 到达则立刻回顶部重收，绝不遗漏短作业退出。
        if drain_wakeup():
            continue

        timeout = None
        if cancel_sig != 0:
            now = time.monotonic()
            if not cancel_forwarded:
                cancel_first_seen = now
                try:
                    os.killpg(pid, cancel_sig)
                except OSError:
                    pass
                if not leader_reaped:
                    try:
                        os.kill(pid, cancel_sig)
                    except OSError:
                        pass
                cancel_forwarded = True

            deeper_active = (
                has_active_descendant_runner(session_dir, owner_token, expected_uid)
                and (now - cancel_first_seen) < NESTED_BACKSTOP_SEC
            )
            if deeper_active:
                grace_start = 0.0
                timeout = 0.05
            else:
                if grace_start == 0.0:
                    grace_start = now
                elapsed = now - grace_start
                if elapsed >= grace_sec:
                    try:
                        os.killpg(pid, signal.SIGKILL)
                    except OSError:
                        pass
                    if not leader_reaped:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except OSError:
                            pass
                    for cpid in list_direct_children():
                        try:
                            if os.getpgid(cpid) == cpid:
                                os.killpg(cpid, signal.SIGKILL)
                        except OSError:
                            pass
                        try:
                            os.kill(cpid, signal.SIGKILL)
                        except OSError:
                            pass
                    kill_sent = True
                    timeout = 0.02
                else:
                    timeout = min(0.05, max(0.005, grace_sec - elapsed))

        try:
            select.select([sig_r], [], [], timeout)
        except InterruptedError:
            pass

    if cancel_sig != 0 and (kill_sent or leader_rc == 0):
        return 128 + cancel_sig
    return leader_rc


def run_inner_mode(argv):
    sep = argv.index("--")
    meta = argv[:sep]
    cmd = argv[sep + 1:]
    mode, uid_s, gid_s, depth_s, ip_bin, helper_bin, arg1, arg2 = meta
    uid = int(uid_s)
    gid = int(gid_s)
    cur_depth = int(depth_s)
    if cur_depth > MAX_DEPTH:
        sys.stderr.write(f"ERROR: ns-run.sh nesting depth {cur_depth} exceeds maximum supported depth ({MAX_DEPTH}); refusing to run\n")
        sys.exit(2)

    enable_subreaper()

    session_dir = ""
    own_session_dir = False
    marker_path = ""
    try:
        if mode == "userns":
            owner_uid = os.getuid()
            caller_path, caller_home = arg1, arg2
            prev_anc = ""
            if cur_depth == 0:
                session_dir = tempfile.mkdtemp(prefix="ohmynet-ns-run-sess.")
                own_session_dir = True
            else:
                cand = os.environ.get("NS_RUN_SESSION_DIR", "")
                if validate_session_dir(cand, owner_uid):
                    session_dir = cand
                    prev_anc = os.environ.get("NS_RUN_ANCESTORS", "")
                else:
                    session_dir = tempfile.mkdtemp(prefix="ohmynet-ns-run-sess.")
                    own_session_dir = True
            next_anc = f"{prev_anc},{MY_TOKEN}" if prev_anc else MY_TOKEN
            owner_token = MY_TOKEN
            marker_path = create_marker(session_dir, prev_anc)

            child_env = os.environ.copy()
            child_env.pop("NS_RUN_INNER_MODE", None)
            child_env["PATH"] = caller_path
            if caller_home:
                child_env["HOME"] = caller_home
            child_env["NS_RUN_DEPTH"] = str(cur_depth + 1)
            child_env["NS_RUN_SESSION_DIR"] = session_dir
            child_env["NS_RUN_ANCESTORS"] = next_anc
            child_cmd = [helper_bin, "--user", f"--map-user={uid}", f"--map-group={gid}", "--"] + cmd
        elif mode == "rootns":
            owner_uid = uid
            inner_script_path, env_file = arg1, arg2
            session_dir, owner_token = peek_session_info_from_env_file(env_file, owner_uid)
            child_env = {"PATH": TRUSTED_PATH}
            child_cmd = [
                helper_bin, f"--reuid={uid}", f"--regid={gid}", "--init-groups", "--",
                "/usr/bin/env", "-i", "--", "NS_RUN_INNER_MODE=exec_child",
                "/bin/bash", inner_script_path, "--__ns_run_exec_child__", env_file, "--",
            ] + cmd
        else:
            sys.stderr.write(f"ERROR: unknown inner mode '{mode}'\n")
            sys.exit(2)

        drain_wakeup()
        if cancel_sig != 0:
            return ("cancel", 128 + cancel_sig)

        baseline = read_tx_packets(ip_bin)
        if baseline is None:
            return ("exit", 1)
        sys.stdout.write(f"LEAK-BASELINE tx_packets={baseline}\n")
        sys.stdout.flush()

        drain_wakeup()
        if cancel_sig == 0:
            rc = supervise_one(child_cmd, child_env, GRACE_SEC, session_dir, owner_token, owner_uid)
        else:
            rc = 128 + cancel_sig

        after = read_tx_packets(ip_bin)
        if after is None:
            return ("exit", 1)
        delta = after - baseline
        sys.stdout.write(f"LEAK-AFTER tx_packets={after} delta={delta}\n")
        sys.stdout.flush()

        if delta != 0:
            sys.stderr.write(
                f"ERROR: network leak detected on d0: {delta} outbound packet(s) transmitted "
                f"(baseline={baseline}, after={after})\n"
            )
            return ("exit", 1)

        drain_wakeup()
        if cancel_sig != 0:
            return ("cancel", 128 + cancel_sig)
        return ("exit", rc)
    finally:
        remove_file_quiet(marker_path)
        if own_session_dir and session_dir:
            shutil.rmtree(session_dir, ignore_errors=True)


def run_rootns_outer(argv):
    sep = argv.index("--")
    meta = argv[:sep]
    cmd = argv[sep + 1:]
    script_path, uid_s, gid_s, depth_s = meta
    uid = int(uid_s)
    gid = int(gid_s)
    cur_depth = int(depth_s)
    if cur_depth > MAX_DEPTH:
        sys.stderr.write(f"ERROR: ns-run.sh nesting depth {cur_depth} exceeds maximum supported depth ({MAX_DEPTH}); refusing to run\n")
        sys.exit(2)

    enable_subreaper()

    sudo_bin = shutil.which("sudo")
    if not sudo_bin:
        sys.stderr.write("ERROR: OHMYNET_NS_RUN_ALLOW_SUDO=1 was set, but sudo is unavailable; refusing to run on host network\n")
        sys.exit(1)

    caller_path = os.environ.get("PATH", "")
    env_dir = ""
    session_dir = ""
    own_session_dir = False
    marker_path = ""
    try:
        probe_cmd = [sudo_bin, "-n", "--", "/usr/bin/env", "-i", "--", f"PATH={TRUSTED_PATH}", "unshare", "-n", "true"]
        probe_rc = supervise_one(probe_cmd, os.environ.copy(), GRACE_SEC, "", "", uid, quiet_io=True)
        drain_wakeup()
        if cancel_sig != 0:
            return ("cancel", 128 + cancel_sig)
        if probe_rc != 0:
            sys.stderr.write(
                "ERROR: unable to create isolated network namespace "
                "(unprivileged 'unshare -rn' failed and 'sudo -n unshare -n' is unavailable); "
                "refusing to run on host network\n"
            )
            return ("exit", 1)

        tmp_base = os.environ.get("TMPDIR") or "/tmp"
        mktemp_bin = shutil.which("mktemp")
        old_umask = os.umask(0o077)
        try:
            if mktemp_bin:
                p = subprocess.Popen(
                    [mktemp_bin, "-d", os.path.join(tmp_base, "ohmynet-ns-run.XXXXXX")],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    close_fds=True,
                )
                out, err = p.communicate()
                if p.returncode != 0 or not out.strip():
                    sys.stderr.write(f"ERROR: failed to create private env dir: {err}\n")
                    return ("exit", 1)
                env_dir = out.strip()
            else:
                env_dir = tempfile.mkdtemp(prefix="ohmynet-ns-run.", dir=tmp_base)
        finally:
            os.umask(old_umask)

        drain_wakeup()
        if cancel_sig != 0:
            return ("cancel", 128 + cancel_sig)

        prev_anc = ""
        if cur_depth == 0:
            session_dir = tempfile.mkdtemp(prefix="ohmynet-ns-run-sess.", dir=tmp_base)
            own_session_dir = True
        else:
            cand = os.environ.get("NS_RUN_SESSION_DIR", "")
            if validate_session_dir(cand, uid):
                session_dir = cand
                prev_anc = os.environ.get("NS_RUN_ANCESTORS", "")
            else:
                session_dir = tempfile.mkdtemp(prefix="ohmynet-ns-run-sess.", dir=tmp_base)
                own_session_dir = True
        next_anc = f"{prev_anc},{MY_TOKEN}" if prev_anc else MY_TOKEN
        marker_path = create_marker(session_dir, prev_anc)

        env_file = os.path.join(env_dir, "child.env")
        entries = [
            f"PATH={caller_path}",
            f"NS_RUN_DEPTH={cur_depth + 1}",
            f"NS_RUN_SESSION_DIR={session_dir}",
            f"NS_RUN_ANCESTORS={next_anc}",
        ]
        for key in ALLOWED_CHILD_ENV_KEYS:
            if key in os.environ:
                entries.append(f"{key}={os.environ[key]}")
        payload = ("\x00".join(entries) + "\x00").encode("utf-8", errors="surrogateescape")
        old_umask = os.umask(0o077)
        try:
            fd = os.open(env_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        finally:
            os.umask(old_umask)

        drain_wakeup()
        if cancel_sig != 0:
            return ("cancel", 128 + cancel_sig)

        sudo_cmd = [
            sudo_bin, "-n", "--", "/usr/bin/env", "-i", "--",
            f"PATH={TRUSTED_PATH}", "NS_RUN_INNER_MODE=rootns",
        ]
        if cur_depth > 0:
            sudo_cmd.append(f"NS_RUN_DEPTH={cur_depth}")
        sudo_cmd.extend([
            "unshare", "-n", "/bin/bash", script_path, "--__ns_run_inner__",
            "rootns", str(uid), str(gid), env_file, "--",
        ])
        sudo_cmd.extend(cmd)

        rc = supervise_one(sudo_cmd, os.environ.copy(), ROOTNS_WRAPPER_GRACE_SEC, session_dir, MY_TOKEN, uid)
        drain_wakeup()
        if cancel_sig != 0:
            return ("cancel", 128 + cancel_sig)
        return ("exit", rc)
    finally:
        remove_file_quiet(marker_path)
        if env_dir:
            shutil.rmtree(env_dir, ignore_errors=True)
        if own_session_dir and session_dir:
            shutil.rmtree(session_dir, ignore_errors=True)


def main():
    action = sys.argv[1]
    if action == "inner":
        kind, code = run_inner_mode(sys.argv[2:])
    elif action == "rootns-outer":
        kind, code = run_rootns_outer(sys.argv[2:])
    else:
        sys.stderr.write(f"ERROR: unknown supervisor action '{action}'\n")
        sys.exit(2)
    if kind == "cancel":
        reraise_cancel()
    sys.exit(code)


main()
__NS_RUN_SUPERVISOR_PY__

parse_and_validate_depth() {
  local raw="${NS_RUN_DEPTH:-0}"
  case "${raw}" in
    ''|*[!0-9]*)
      echo "ERROR: invalid NS_RUN_DEPTH '${raw}'; refusing to run" >&2
      exit 2
      ;;
  esac
  local depth=$((10#${raw}))
  if [ "${depth}" -gt "${MAX_NESTING_DEPTH}" ]; then
    echo "ERROR: ns-run.sh nesting depth ${depth} exceeds maximum supported depth (${MAX_NESTING_DEPTH}); refusing to run" >&2
    exit 2
  fi
  REPLY=${depth}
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
    NS_RUN_DEPTH|NS_RUN_SESSION_DIR|NS_RUN_ANCESTORS|OHMYNET_NS_RUN_ALLOW_SUDO|OHMYNET_NS_RUN_HELPER_MODE|OHMYNET_NS_RUN_HELPER_NONCE)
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

  local cur_depth
  parse_and_validate_depth
  cur_depth=${REPLY}

  # 引导与收尾全程使用固定可信系统 PATH，绝不把调用方 PATH 暴露给特权父 shell。
  export PATH="${TRUSTED_SYSTEM_PATH}"

  local ip_bin python_bin helper_bin arg1="" arg2=""
  ip_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v ip || true)
  python_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v python3 || true)
  if [ -z "${ip_bin}" ]; then
    echo "ERROR: ip (iproute2) is required by tools/ns-run.sh" >&2
    exit 127
  fi
  if [ -z "${python_bin}" ]; then
    echo "ERROR: python3 is required by tools/ns-run.sh" >&2
    exit 127
  fi

  if [ "${mode}" = "userns" ]; then
    if [ "$#" -lt 3 ]; then
      echo "ERROR: malformed userns invocation" >&2
      exit 2
    fi
    arg1=$1
    arg2=$2
    shift 2
    helper_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v unshare || true)
    if [ -z "${helper_bin}" ]; then
      echo "ERROR: unshare is required by tools/ns-run.sh" >&2
      exit 127
    fi
  elif [ "${mode}" = "rootns" ]; then
    if [ "$#" -lt 3 ]; then
      echo "ERROR: malformed rootns invocation" >&2
      exit 2
    fi
    arg2=$1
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
    helper_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v setpriv || true)
    if [ -z "${helper_bin}" ]; then
      echo "ERROR: setpriv is required to drop privileges in root netns mode" >&2
      exit 127
    fi
    arg1=$(resolve_script_path)
  else
    echo "ERROR: unknown inner mode '${mode}'" >&2
    exit 2
  fi

  setup_netns "${ip_bin}"

  exec "${python_bin}" -c "${SUPERVISOR_PY}" \
    inner "${mode}" "${uid}" "${gid}" "${cur_depth}" "${ip_bin}" "${helper_bin}" "${arg1}" "${arg2}" -- "$@"
}

if [ "${1:-}" = "--__ns_run_inner__" ]; then
  if [ "${NS_RUN_INNER_MODE:-}" != "userns" ] && [ "${NS_RUN_INNER_MODE:-}" != "rootns" ]; then
    echo "ERROR: refusing direct invocation of internal ns-run.sh helper entrypoint" >&2
    exit 2
  fi
  shift
  run_inner "$@"
fi

if [ "${1:-}" = "--__ns_run_exec_child__" ]; then
  if [ "${NS_RUN_INNER_MODE:-}" != "exec_child" ]; then
    echo "ERROR: refusing direct invocation of internal ns-run.sh helper entrypoint" >&2
    exit 2
  fi
  shift
  exec_child "$@"
fi

case "${1:-}" in
  --__ns_run_*)
    echo "ERROR: unknown internal ns-run entrypoint '${1}'" >&2
    exit 2
    ;;
esac

if [ "$#" -eq 0 ]; then
  echo "Usage: $0 <command> [args...]" >&2
  exit 2
fi

caller_uid=$(id -u)
caller_gid=$(id -g)
if [ "${caller_uid}" -eq 0 ]; then
  echo "ERROR: refusing to run tools/ns-run.sh as uid 0; run as a non-root user" >&2
  exit 1
fi

parse_and_validate_depth
cur_depth=${REPLY}

if ! PATH="${PATH}:${TRUSTED_SYSTEM_PATH}" command -v unshare >/dev/null 2>&1; then
  echo "ERROR: unshare is required by tools/ns-run.sh" >&2
  exit 127
fi

if ! PATH="${PATH}:${TRUSTED_SYSTEM_PATH}" command -v ip >/dev/null 2>&1; then
  echo "ERROR: ip (iproute2) is required by tools/ns-run.sh" >&2
  exit 127
fi

python_bin=$(PATH="${TRUSTED_SYSTEM_PATH}" command -v python3 || true)
if [ -z "${python_bin}" ]; then
  echo "ERROR: python3 is required by tools/ns-run.sh" >&2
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

exec "${python_bin}" -c "${SUPERVISOR_PY}" \
  rootns-outer "${script_path}" "${caller_uid}" "${caller_gid}" "${cur_depth}" -- "$@"
