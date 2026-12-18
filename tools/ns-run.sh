#!/usr/bin/env bash
# 在仅有回环接口 lo 与假网卡 d0 的隔离网络命名空间中执行命令。
# 任何尝试离开回环的流量都会被路由到 d0 并被丢弃（不会离开宿主机），
# 其外发包计数由 d0 TX 精确统计；只要 delta != 0 即以非 0 退出码硬失败。
#
# 注意边界：delta=0 仅代表观察到的隔离网卡 d0 TX 增量为 0，不提供文件系统、
# 宿主机 Unix socket 或本地 DNS 缓存服务隔离；测试不得依赖宿主解析代理。
#
# 用法：./tools/ns-run.sh <命令> [参数...]
# - 先决条件（Linux）：unshare、ip（iproute2）、python3（以隔离模式 -I 运行，仅用标准库，
#   提供 PR_SET_CHILD_SUBREAPER、自管道信号唤醒、poll 等待与 waitpid(-1) 原子收尾），以及 rootns 模式下的 setpriv。
# - 定位为非交互测试运行器：每次运行在独立会话与进程组（os.setsid）及内核子进程收割器
#   （PR_SET_CHILD_SUBREAPER）下监督执行，恢复子进程的标准信号处置（含 SIGPIPE/SIGXFSZ），
#   保留调用方标准输入（含管道与终端 FD 0，不触发后台进程组 SIGTTIN）；
#   - 默认 userns 模式不经 sudo，除标准流（FD 0/1/2）外同时保留调用方继承的额外 FD（FD 3+）；
#   - 受限 CI rootns 模式（OHMYNET_NS_RUN_ALLOW_SUDO=1）经 sudo 默认 --close-from 策略，仅保证标准流（FD 0/1/2），
#     不放宽 sudo 策略以透传额外 FD；
# - 嵌套深度契约：仅接受显式字面量深度 0、1、2（最多 2 层嵌套 / 共 3 层，拒绝非约定字符串或超限深度），
#   非法或超限深度在创建命名空间、调用 sudo 或启动任何负载前即退出码 2 拒绝；
#   受支持的嵌套层通过仅属主可访问（0700）的会话目录（NS_RUN_SESSION_DIR）中按祖先令牌直接寻址的
#   0700 子目录（a.<token>/）独占创建有界 0600 非秘密完成标记并保留专用 O_CLOEXEC 回执描述符
#   （不扫描无关兄弟，流式枚举超限时返回 unknown 而非无后代，
#   且协调目录或元数据无法初始化/校验时在启动负载前明确失败，绝不静默降级），
#   外层结合内核 PR_SET_CHILD_SUBREAPER 与 waitpid(-1)==ECHILD 原子等待整棵作业树结束；
# - 区分取消信号「送达」「本地消费」与「逐祖先回执」：
#   - 本地消费：单调取消状态贯穿探测、启动、等待、TX 校验与退出清理（清理完成后再裁定最终退出状态），
#     同一取消请求在单个 runner 实例内只消费一次，重复送达绝不触发二次清理；
#   - 逐祖先回执：嵌套子 runner 消费取消后，通过本次独占创建的专用描述符并核验对象身份，
#     向每个祖先的标记分别追加单字节幂等回执（不可分割写，遇瞬时错误仅在剩余兜底窗口内重试未成功的祖先，永久错误或对象失效停止重试）；
#   - 信号送达与所有权回收：正常与异常收尾共用同一以 ECHILD 为终点的所有权回收循环（启动负载前先验证内核子进程枚举能力可用）；
#     单轮发信号严格依据当前活跃所有权（先确定所有已覆盖归属组各送达一次，再仅向未被覆盖的自有 PID 单发送达，
#     已回收组长绝不复用旧缓存组号，失败送达不计入已送达），
#     给予 2s 协作宽限期（如检测到更深层受支持子 runner 已发布回执、已被接管为直接子进程或目录扫描超限，
#     则在安全兜底上限内保留有界协作窗口；若回执晚于首轮组播送达，接管后可补发一次定向送达并由内层幂等消费一次），
#     超时后仅对归属本次作业的活跃目标升级 SIGKILL 并回收到 ECHILD，再校验最终 d0 TX 计数；
# - 默认/本机模式仅使用无特权用户与网络命名空间（unshare -rn），绝不探测或调用 sudo，失败即退出；
# - 仅当显式设置 OHMYNET_NS_RUN_ALLOW_SUDO=1（专用于无特权 userns 受限的 CI Runner）时，
#   才允许使用 sudo -n 以最小可信环境创建隔离网络命名空间，并在配置完成后通过 setpriv
#   一次性降权回非 root UID/GID；调用方白名单环境变量（含 *_PROXY）经 Python tempfile.mkdtemp 创建的
#   0700 目录内 0600 child.env 文件仅在降权后的 exec_child 中打开并加载，特权阶段绝不打开 env_dir 内任何文件
#   （非秘密会话协调目录路径与祖先令牌直接经可信参数通道传入并在启动前完成 FD 级所有权与权限核验），
#   任何秘密或代理值绝不进入 sudo/setpriv/env 的命令行参数或日志；
# - 两种模式均拒绝以 uid 0 执行测试。

set -euo pipefail
set +m

TRUSTED_SYSTEM_PATH="/usr/sbin:/sbin:/usr/bin:/bin"

read -r -d '' SUPERVISOR_PY <<'__NS_RUN_SUPERVISOR_PY__' || true
import ctypes
import errno
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

TRUSTED_PATH = "/usr/sbin:/sbin:/usr/bin:/bin"
GRACE_SEC = 2.0
ROOTNS_WRAPPER_GRACE_SEC = 3.5
NESTED_BACKSTOP_SEC = 8.0
PR_SET_CHILD_SUBREAPER = 36
MAX_MARKER_BYTES = 256
MARKER_ACK_BYTE = b"A"
MAX_ANCESTOR_DESCENDANT_ENTRIES = 64

OWNER_TOKEN_RE = re.compile(r"^[0-9]+-[0-9a-f]{8}$")

ALLOWED_CHILD_ENV_KEYS = (
    "HOME", "GOPATH", "GOCACHE", "GOMODCACHE", "GOROOT", "GOTOOLCHAIN", "CGO_ENABLED",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "ALL_PROXY", "all_proxy",
    "TMPDIR", "USER", "LOGNAME", "PNPM_HOME", "COREPACK_HOME",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "CI", "GITHUB_ACTIONS",
    "OHMYNET_NS_RUN_ALLOW_SUDO", "OHMYNET_NS_RUN_HELPER_MODE", "OHMYNET_NS_RUN_HELPER_NONCE",
)

CHILD_DEFAULT_SIGNALS = (
    signal.SIGINT,
    signal.SIGQUIT,
    signal.SIGTERM,
    signal.SIGHUP,
    signal.SIGCHLD,
    signal.SIGPIPE,
    signal.SIGXFSZ,
)

MY_TOKEN = f"{os.getpid()}-{os.urandom(4).hex()}"

sig_r = -1
sig_w = -1
cancel_sig = 0


def parse_depth(raw):
    if raw in ("", "0"):
        return 0
    if raw == "1":
        return 1
    if raw == "2":
        return 2
    raise ValueError(f"invalid or unsupported NS_RUN_DEPTH {raw!r} (supported: 0, 1, 2)")


def _on_signal(signum, _frame):
    global cancel_sig
    if signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP) and cancel_sig == 0:
        cancel_sig = signum


def install_signal_wakeup():
    global sig_r, sig_w
    if sig_r >= 0:
        return
    sig_r, sig_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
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
    if sig_r < 0:
        return False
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


TRANSIENT_OPEN_ERRNOS = frozenset((errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.EAGAIN, errno.EINTR))


def parse_ancestors(raw, expected_count):
    if expected_count == 0:
        if raw:
            raise ValueError(f"unexpected NS_RUN_ANCESTORS at depth 0: {raw!r}")
        return []
    if not raw:
        raise ValueError(f"missing NS_RUN_ANCESTORS for depth {expected_count}")
    tokens = raw.split(",")
    if len(tokens) != expected_count:
        raise ValueError(
            f"NS_RUN_ANCESTORS length mismatch for depth {expected_count}: got {len(tokens)}"
        )
    seen = set()
    out = []
    for tok in tokens:
        if not OWNER_TOKEN_RE.match(tok):
            raise ValueError(f"invalid NS_RUN_ANCESTORS token {tok!r}")
        if tok in seen:
            raise ValueError(f"duplicate NS_RUN_ANCESTORS token {tok!r}")
        seen.add(tok)
        out.append(tok)
    return out


def _check_dir_fd(dfd, expected_uid):
    try:
        st = os.fstat(dfd)
    except OSError as exc:
        os.close(dfd)
        return -1, ("transient" if exc.errno in TRANSIENT_OPEN_ERRNOS else "invalid")
    if (
        not stat.S_ISDIR(st.st_mode)
        or st.st_uid != expected_uid
        or (st.st_mode & 0o777) != 0o700
    ):
        os.close(dfd)
        return -1, "invalid"
    return dfd, "ok"


def _open_dir_fd_checked(path, expected_uid, parent_dfd=None):
    if not path:
        return -1, "invalid"
    if parent_dfd is not None and (parent_dfd < 0 or "/" in path or path in (".", "..")):
        return -1, "invalid"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        if parent_dfd is None:
            dfd = os.open(path, flags)
        else:
            dfd = os.open(path, flags, dir_fd=parent_dfd)
    except OSError as exc:
        return -1, ("transient" if exc.errno in TRANSIENT_OPEN_ERRNOS else "invalid")
    return _check_dir_fd(dfd, expected_uid)


def open_validated_dir_fd(path, expected_uid):
    dfd, _ = _open_dir_fd_checked(path, expected_uid)
    return dfd


def open_validated_subdir_fd(parent_dfd, name, expected_uid):
    dfd, _ = _open_dir_fd_checked(name, expected_uid, parent_dfd=parent_dfd)
    return dfd


def read_validated_regular_in_dir_checked(dfd, name, expected_uid, max_bytes):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dfd)
    except OSError as exc:
        return None, (exc.errno in TRANSIENT_OPEN_ERRNOS)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != expected_uid
            or (st.st_mode & 0o077) != 0
            or st.st_size > max_bytes
        ):
            return None, False
        chunks = []
        total = 0
        while True:
            buf = os.read(fd, max_bytes - total + 1)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                return None, False
            chunks.append(buf)
        return b"".join(chunks), False
    except OSError as exc:
        return None, (exc.errno in TRANSIENT_OPEN_ERRNOS)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def write_all(fd, data):
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except InterruptedError:
            continue
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def validate_session_dir(path, expected_uid):
    dfd = open_validated_dir_fd(path, expected_uid)
    if dfd < 0:
        return False
    os.close(dfd)
    return True


def validate_ancestor_dir(session_dir, owner_token, expected_uid):
    if not owner_token or not OWNER_TOKEN_RE.match(owner_token):
        return False
    sfd = open_validated_dir_fd(session_dir, expected_uid)
    if sfd < 0:
        return False
    try:
        afd = open_validated_subdir_fd(sfd, f"a.{owner_token}", expected_uid)
        if afd < 0:
            return False
        os.close(afd)
        return True
    finally:
        os.close(sfd)


def create_ancestor_dir(session_dir, owner_token, expected_uid):
    if not owner_token or not OWNER_TOKEN_RE.match(owner_token):
        raise ValueError(f"invalid owner token {owner_token!r}")
    sfd = open_validated_dir_fd(session_dir, expected_uid)
    if sfd < 0:
        raise OSError(errno.EACCES, "session directory failed ownership/mode validation", session_dir)
    name = f"a.{owner_token}"
    old_umask = os.umask(0o077)
    try:
        os.mkdir(name, 0o700, dir_fd=sfd)
    finally:
        os.umask(old_umask)
        os.close(sfd)
    return os.path.join(session_dir, name)


def cleanup_descendant_markers(marker_records):
    for rec in marker_records:
        fd = rec.get("fd", -1)
        if fd >= 0:
            rec["fd"] = -1
            try:
                os.close(fd)
            except OSError:
                pass
        path = rec.get("path", "")
        if not path:
            continue
        dev = rec.get("dev")
        ino = rec.get("ino")
        if dev is not None and ino is not None:
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if st.st_dev != dev or st.st_ino != ino:
                continue
        remove_file_quiet(path)


def create_descendant_markers(session_dir, prev_ancestors, expected_uid, self_pid=None):
    if not prev_ancestors:
        return []
    sfd = open_validated_dir_fd(session_dir, expected_uid)
    if sfd < 0:
        raise OSError(errno.EACCES, "session directory failed ownership/mode validation", session_dir)
    created = []
    marker_pid = os.getpid() if self_pid is None else int(self_pid)
    marker_name = f"r.{marker_pid}.{MY_TOKEN}"
    old_umask = os.umask(0o077)
    try:
        for anc in prev_ancestors:
            afd = open_validated_subdir_fd(sfd, f"a.{anc}", expected_uid)
            if afd < 0:
                raise OSError(errno.ENOENT, f"missing or invalid ancestor coordination dir for {anc}")
            try:
                payload = (anc + "\n").encode("ascii")
                fd = os.open(
                    marker_name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    0o600,
                    dir_fd=afd,
                )
                rec = {
                    "ancestor": anc,
                    "path": os.path.join(session_dir, f"a.{anc}", marker_name),
                    "fd": fd,
                    "dev": None,
                    "ino": None,
                    "acked": False,
                    "terminal": False,
                }
                # 独占创建成功即纳入回滚清单，确保后续 fstat/write_all 失败时也能关闭专用描述符并清理本文件，绝不误删既有文件。
                created.append(rec)
                st = os.fstat(fd)
                rec["dev"] = st.st_dev
                rec["ino"] = st.st_ino
                write_all(fd, payload)
            finally:
                os.close(afd)
        return created
    except BaseException:
        cleanup_descendant_markers(created)
        raise
    finally:
        os.umask(old_umask)
        os.close(sfd)


def acknowledge_descendant_markers(marker_records, expected_uid):
    # 通过本次独占创建时保留的专用 O_CLOEXEC 描述符并核验对象身份逐祖先发布回执：
    # 仅对瞬时失败的祖先保留待重试状态并返回 False；已成功或不可恢复终态的祖先不再重发。
    all_settled = True
    for rec in marker_records:
        if rec.get("acked") or rec.get("terminal"):
            continue
        fd = rec.get("fd", -1)
        if fd < 0:
            rec["terminal"] = True
            continue
        try:
            st = os.fstat(fd)
        except OSError as exc:
            if exc.errno in TRANSIENT_OPEN_ERRNOS:
                all_settled = False
                continue
            rec["terminal"] = True
            rec["fd"] = -1
            try:
                os.close(fd)
            except OSError:
                pass
            continue
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != expected_uid
            or (st.st_mode & 0o077) != 0
            or st.st_nlink == 0
            or st.st_dev != rec.get("dev")
            or st.st_ino != rec.get("ino")
            or st.st_size + len(MARKER_ACK_BYTE) > MAX_MARKER_BYTES
        ):
            rec["terminal"] = True
            rec["fd"] = -1
            try:
                os.close(fd)
            except OSError:
                pass
            continue
        try:
            # 单字节回执在 POSIX write 下不可分割，不存在半行短写污染；遇瞬时错误 0 字节落盘后可安全重试。
            write_all(fd, MARKER_ACK_BYTE)
        except OSError as exc:
            if exc.errno in TRANSIENT_OPEN_ERRNOS:
                all_settled = False
                continue
            rec["terminal"] = True
            rec["fd"] = -1
            try:
                os.close(fd)
            except OSError:
                pass
            continue
        rec["acked"] = True
        rec["fd"] = -1
        try:
            os.close(fd)
        except OSError:
            pass
    return all_settled


def remove_file_quiet(path):
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def check_pid_active_in_proc(pid):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(f"/proc/{pid}/stat", flags)
    except OSError as exc:
        return "transient" if exc.errno in TRANSIENT_OPEN_ERRNOS else "inactive"
    try:
        raw = os.read(fd, 512).decode("ascii", errors="ignore")
    except OSError as exc:
        return "transient" if exc.errno in TRANSIENT_OPEN_ERRNOS else "inactive"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    idx = raw.rfind(") ")
    if idx < 0 or idx + 2 >= len(raw):
        return "inactive"
    return "active" if raw[idx + 2] not in ("Z", "X") else "inactive"


def inspect_descendant_runners(
    session_dir,
    owner_token,
    expected_uid,
    max_entries=MAX_ANCESTOR_DESCENDANT_ENTRIES,
    pid_active_fn=None,
):
    if not session_dir and not owner_token:
        return "none", {}
    if not owner_token or not OWNER_TOKEN_RE.match(owner_token):
        return "invalid", {}
    sfd, s_status = _open_dir_fd_checked(session_dir, expected_uid)
    if sfd < 0:
        return ("unknown" if s_status == "transient" else "invalid"), {}
    try:
        afd, a_status = _open_dir_fd_checked(f"a.{owner_token}", expected_uid, parent_dfd=sfd)
    finally:
        os.close(sfd)
    if afd < 0:
        return ("unknown" if a_status == "transient" else "invalid"), {}

    active_instances = {}
    saw_transient = False
    try:
        seen = 0
        with os.scandir(afd) as it:
            for entry in it:
                seen += 1
                if seen > max_entries:
                    # 超过单次枚举上限且尚未完结：明确报告 unknown 并返回已收集的活跃后代实例。
                    return "unknown", active_instances
                parts = entry.name.split(".")
                if len(parts) != 3 or parts[0] != "r" or not parts[1].isdigit():
                    continue
                if not OWNER_TOKEN_RE.match(parts[2]):
                    continue
                pid = int(parts[1])
                if pid <= 1 or pid == os.getpid():
                    continue
                raw, transient = read_validated_regular_in_dir_checked(
                    afd, entry.name, expected_uid, MAX_MARKER_BYTES
                )
                if transient:
                    saw_transient = True
                    continue
                if raw is None:
                    continue
                base_payload = (owner_token + "\n").encode("ascii")
                if raw == base_payload:
                    is_acked = False
                elif (
                    raw.startswith(base_payload)
                    and len(raw) > len(base_payload)
                    and all(b == MARKER_ACK_BYTE[0] for b in raw[len(base_payload):])
                ):
                    is_acked = True
                else:
                    continue
                if pid_active_fn is None:
                    pid_state = check_pid_active_in_proc(pid)
                else:
                    try:
                        res = pid_active_fn(pid)
                    except OSError as exc:
                        pid_state = "transient" if exc.errno in TRANSIENT_OPEN_ERRNOS else "inactive"
                    else:
                        if res is True or res == "active":
                            pid_state = "active"
                        elif res in ("transient", "unknown"):
                            pid_state = "transient"
                        else:
                            pid_state = "inactive"
                if pid_state == "active":
                    inst = (pid, parts[2])
                    active_instances[inst] = active_instances.get(inst, False) or is_acked
                elif pid_state == "transient":
                    saw_transient = True
        if saw_transient:
            return "unknown", active_instances
        return ("active" if active_instances else "none"), active_instances
    except OSError:
        return "unknown", active_instances
    finally:
        os.close(afd)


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


class PosixProcessBackend:
    def get_my_pgid(self):
        return os.getpgrp()

    def getpgid(self, pid):
        return os.getpgid(pid)

    def kill(self, pid, sig):
        os.kill(pid, sig)

    def killpg(self, pgid, sig):
        os.killpg(pgid, sig)

    def waitpid_nohang(self):
        return os.waitpid(-1, os.WNOHANG)

    def list_direct_children(self):
        pids = []
        with open(f"/proc/self/task/{os.getpid()}/children", "r", encoding="ascii") as f:
            for tok in f.read().split():
                if tok.isdigit():
                    pids.append(int(tok))
        return pids

    def verify_children_enumeration(self):
        try:
            self.list_direct_children()
        except OSError as exc:
            raise RuntimeError(
                f"kernel child enumeration unavailable (/proc/self/task/{os.getpid()}/children): {exc}"
            ) from exc

    def monotonic(self):
        return time.monotonic()

    def sleep(self, sec):
        time.sleep(sec)

    def make_poller(self, fd):
        p = select.poll()
        p.register(fd, select.POLLIN)
        return p

    def poll(self, poller, timeout_sec):
        ms = None if timeout_sec is None else max(0, int(timeout_sec * 1000))
        poller.poll(ms)

    def spawn(self, cmd, child_env, quiet_io):
        exec_r, exec_w = os.pipe2(os.O_CLOEXEC)
        try:
            pid = os.fork()
        except BaseException:
            os.close(exec_r)
            os.close(exec_w)
            raise
        if pid == 0:
            try:
                os.close(exec_r)
                if sig_r >= 0:
                    os.close(sig_r)
                if sig_w >= 0:
                    os.close(sig_w)
                signal.set_wakeup_fd(-1)
                for s in CHILD_DEFAULT_SIGNALS:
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
        try:
            # 等待子进程完成 os.setsid() 与 os.execvpe()（CLOEXEC 关闭 exec_w），确保 PGID==pid 已就绪。
            while True:
                try:
                    os.read(exec_r, 1)
                    break
                except InterruptedError:
                    continue
        finally:
            os.close(exec_r)
        return pid


def signal_owned_targets(
    sig,
    leader_pid,
    leader_reaped,
    backend,
    allow_enum_retry=False,
    skip_pgids=None,
    skip_pids=None,
    record_covered_pids=None,
):
    my_pgid = backend.get_my_pgid()
    enum_failed = False
    try:
        children = backend.list_direct_children()
    except OSError:
        if not allow_enum_retry:
            raise
        enum_failed = True
        children = []

    child_pgids = {}
    for cpid in children:
        try:
            child_pgids[cpid] = backend.getpgid(cpid)
        except ProcessLookupError:
            continue
        except PermissionError:
            child_pgids[cpid] = -1

    # Pass 1: 依据当前活跃所有权先汇总所有归属本次作业的进程组（绝不向已回收组长盲发旧组号）。
    owned_pgids = []
    owned_pgid_set = set()

    def add_owned_pgid(pg):
        if pg > 1 and pg != my_pgid and pg not in owned_pgid_set:
            owned_pgid_set.add(pg)
            owned_pgids.append(pg)

    if not leader_reaped:
        add_owned_pgid(leader_pid)
    for cpid, pg in child_pgids.items():
        if pg == leader_pid or pg == cpid:
            add_owned_pgid(pg)

    # Pass 2: 每个尚未通知的归属进程组只发一次组信号，区分本轮实际送达的组与历史已跳过的组。
    covered_pgids = set()
    fresh_covered_pgids = set()
    esrch_pgids = set()
    perm_err_pgids = set()
    for pg in owned_pgids:
        if skip_pgids is not None and pg in skip_pgids:
            covered_pgids.add(pg)
            continue
        try:
            backend.killpg(pg, sig)
            covered_pgids.add(pg)
            fresh_covered_pgids.add(pg)
            if skip_pgids is not None:
                skip_pgids.add(pg)
        except ProcessLookupError:
            esrch_pgids.add(pg)
        except PermissionError:
            perm_err_pgids.add(pg)

    # Pass 3: 仅向未被进程组覆盖的自有 PID 单发，并仅把本轮实际触达的活跃 PID 登记到 record_covered_pids。
    signaled_pids = set()
    if not leader_reaped:
        leader_pg = child_pgids.get(leader_pid, leader_pid)
        if leader_pg in fresh_covered_pgids:
            if record_covered_pids is not None:
                record_covered_pids.add(leader_pid)
            signaled_pids.add(leader_pid)
        elif (
            leader_pg in covered_pgids
            or leader_pid in perm_err_pgids
            or (skip_pgids is not None and leader_pg in skip_pgids)
            or (skip_pids is not None and leader_pid in skip_pids)
        ):
            signaled_pids.add(leader_pid)
        elif leader_pid in esrch_pgids:
            try:
                backend.kill(leader_pid, sig)
                if skip_pids is not None:
                    skip_pids.add(leader_pid)
                if record_covered_pids is not None:
                    record_covered_pids.add(leader_pid)
            except (ProcessLookupError, PermissionError):
                pass
            signaled_pids.add(leader_pid)

    for cpid, pg in child_pgids.items():
        if cpid in signaled_pids:
            continue
        if pg in fresh_covered_pgids:
            if record_covered_pids is not None:
                record_covered_pids.add(cpid)
            signaled_pids.add(cpid)
            continue
        if (
            pg in covered_pgids
            or (skip_pgids is not None and pg in skip_pgids)
            or (skip_pids is not None and cpid in skip_pids)
        ):
            continue
        try:
            backend.kill(cpid, sig)
            if skip_pids is not None:
                skip_pids.add(cpid)
            if record_covered_pids is not None:
                record_covered_pids.add(cpid)
        except (ProcessLookupError, PermissionError):
            pass
        signaled_pids.add(cpid)

    return not enum_failed


def notify_registered_nested_runners(sig, unacked_instances, delivered_instances, backend, live_children=None):
    if not unacked_instances:
        return set()
    if live_children is None:
        live_children = set(backend.list_direct_children())
    newly_delivered = set()
    for inst in sorted(unacked_instances):
        cpid, _tok = inst
        if inst in delivered_instances or cpid not in live_children:
            continue
        try:
            backend.kill(cpid, sig)
        except (ProcessLookupError, PermissionError):
            # 失败的投递（含 EPERM/ESRCH）绝不计作已送达，保留给后续有效窗口重试或自然回收。
            continue
        delivered_instances.add(inst)
        newly_delivered.add(inst)
    return newly_delivered


def _normalize_deeper_result(res):
    if isinstance(res, tuple):
        status, items = res[0], res[1]
        if isinstance(items, dict):
            return status, dict(items)
        out = {}
        for item in items:
            if isinstance(item, tuple) and len(item) == 2:
                out[item] = False
            else:
                out[(int(item), f"pid-{int(item)}")] = False
        return status, out
    if res is True:
        return "active", {}
    if res is False:
        return "none", {}
    return res, {}


def make_reap_state():
    return {
        "leader_reaped": False,
        "leader_rc": 0,
        "cancel_forwarded": False,
        "cancel_consumed": False,
        "cancel_ack_done": False,
        "cancel_first_seen": None,
        "grace_start": None,
        "kill_sent": False,
        "broadcast_pgids": set(),
        "broadcast_pids": set(),
        "directed_delivered": set(),
    }


def reap_subreaper_tree(
    pid,
    grace_sec,
    backend,
    deeper_check,
    wakeup_drain,
    poller=None,
    forced_sig=0,
    state=None,
    cancel_ack_fn=None,
):
    if state is None:
        state = make_reap_state()

    while True:
        # 1. 先完整收取所有已退出的直接子进程与内核重挂载的后代；仅在 ECHILD 时整棵子树完全结束。
        while True:
            try:
                wpid, status = backend.waitpid_nohang()
            except ChildProcessError:
                return state
            except InterruptedError:
                continue
            if wpid == 0:
                break
            if wpid == pid:
                state["leader_reaped"] = True
                state["leader_rc"] = decode_wait_status(status)

        # 2. 正常路径读取自管道唤醒；异常强制收尾路径（forced_sig != 0）不依赖可能已失效的唤醒/poller。
        if forced_sig == 0 and wakeup_drain():
            continue

        eff_sig = forced_sig if forced_sig != 0 else cancel_sig
        timeout = None
        if eff_sig != 0:
            now = backend.monotonic()
            allow_retry = forced_sig != 0
            if state["cancel_first_seen"] is None:
                state["cancel_first_seen"] = now
            # 区分「本地单调消费一次」与「逐祖先发布回执完成」：
            # 重复送达不触发二次清理；若部分祖先回执遇瞬时错误，仅在剩余兜底窗口内重试未成功祖先。
            if forced_sig == 0 and not state["cancel_consumed"]:
                state["cancel_consumed"] = True

            within_backstop = (now - state["cancel_first_seen"]) < NESTED_BACKSTOP_SEC
            ack_retry_pending = False
            if (
                forced_sig == 0
                and cancel_ack_fn is not None
                and not state["cancel_ack_done"]
                and within_backstop
            ):
                ack_res = cancel_ack_fn()
                if ack_res is None or bool(ack_res):
                    state["cancel_ack_done"] = True
                else:
                    ack_retry_pending = True

            fresh_direct_pids = set()
            if not state["cancel_forwarded"]:
                enum_ok = signal_owned_targets(
                    eff_sig,
                    pid,
                    state["leader_reaped"],
                    backend,
                    allow_enum_retry=allow_retry,
                    skip_pgids=state["broadcast_pgids"],
                    skip_pids=state["broadcast_pids"],
                    record_covered_pids=fresh_direct_pids if forced_sig == 0 else None,
                )
                if enum_ok:
                    state["cancel_forwarded"] = True

            hold_grace_for_deeper = False
            if forced_sig == 0:
                deeper_state, active_instances = _normalize_deeper_result(deeper_check())
                # 仅把本轮首播中确实已作为直接子进程被触达且已登记的实例记入已送达；
                # 绝不依据组号历史推断孙进程或新加入成员是否已收到取消送达。
                if fresh_direct_pids and active_instances:
                    for inst in active_instances:
                        if inst[0] in fresh_direct_pids:
                            state["directed_delivered"].add(inst)

                any_acked = any(acked for acked in active_instances.values())
                owned_instances = set()
                unacked_owned = set()
                if active_instances:
                    live_children = set(backend.list_direct_children())
                    for inst, is_acked in active_instances.items():
                        if inst[0] in live_children:
                            owned_instances.add(inst)
                            if not is_acked:
                                unacked_owned.add(inst)
                    # 仅对已取得直接子进程所有权且尚未看到回执的登记实例定向补发送达；
                    # 若内层已在首轮组播收到取消但回执尚未落盘，此补发由内层单调幂等消费一次，不触发二次清理；
                    # 失败送达（如 EPERM/ESRCH）绝不计入已送达。
                    if within_backstop and unacked_owned:
                        notify_registered_nested_runners(
                            eff_sig,
                            unacked_owned,
                            state["directed_delivered"],
                            backend,
                            live_children=live_children,
                        )

                # 仅当暂不可读（unknown）、存在已发布回执的登记实例（acked）或已接管为直接子进程（owned）时
                # 暂停 SIGKILL 宽限计时；未回执且尚未接管的孙进程不得让无响应外层组长拖满 8s 兜底。
                hold_grace_for_deeper = within_backstop and (
                    deeper_state == "unknown" or any_acked or bool(owned_instances)
                )

            if hold_grace_for_deeper:
                state["grace_start"] = None
                timeout = 0.02 if ack_retry_pending else 0.05
            else:
                if state["grace_start"] is None:
                    state["grace_start"] = now
                elapsed = now - state["grace_start"]
                if elapsed >= grace_sec:
                    signal_owned_targets(
                        signal.SIGKILL,
                        pid,
                        state["leader_reaped"],
                        backend,
                        allow_enum_retry=allow_retry,
                    )
                    state["kill_sent"] = True
                    timeout = 0.02
                elif not state["cancel_forwarded"] or ack_retry_pending:
                    timeout = min(0.02, max(0.005, grace_sec - elapsed))
                else:
                    timeout = min(0.05, max(0.005, grace_sec - elapsed))

        try:
            if forced_sig == 0 and poller is not None:
                backend.poll(poller, timeout)
            else:
                backend.sleep(0.02 if timeout is None else timeout)
        except InterruptedError:
            pass


def supervise_one(
    cmd,
    child_env,
    grace_sec,
    session_dir,
    owner_token,
    expected_uid,
    quiet_io=False,
    backend=None,
    deeper_check=None,
    wakeup_drain=None,
    cancel_ack_fn=None,
):
    if backend is None:
        backend = PosixProcessBackend()
    if deeper_check is None:
        deeper_check = lambda: inspect_descendant_runners(session_dir, owner_token, expected_uid)
    if wakeup_drain is None:
        wakeup_drain = drain_wakeup

    wakeup_drain()
    if cancel_sig != 0:
        if cancel_ack_fn is not None:
            cancel_ack_fn()
        return 128 + cancel_sig

    # 启动任何负载前先核验内核子进程枚举能力可用，避免启动后把读取失败静默当作空列表。
    backend.verify_children_enumeration()

    # 预检返回后再消费一次取消状态，确保预检期间到达的取消信号绝不会继续调用 spawn。
    wakeup_drain()
    if cancel_sig != 0:
        if cancel_ack_fn is not None:
            cancel_ack_fn()
        return 128 + cancel_sig

    pid = backend.spawn(cmd, child_env, quiet_io)
    state = make_reap_state()

    try:
        poller = backend.make_poller(sig_r) if sig_r >= 0 else None
        reap_subreaper_tree(
            pid,
            grace_sec,
            backend,
            deeper_check,
            wakeup_drain,
            poller=poller,
            forced_sig=0,
            state=state,
            cancel_ack_fn=cancel_ack_fn,
        )
    except BaseException:
        # 正常与异常收尾共用同一以 ECHILD 为终点的所有权回收循环，覆盖多代异步重挂载并保留原异常。
        reap_subreaper_tree(
            pid,
            min(grace_sec, 0.5),
            backend,
            deeper_check,
            wakeup_drain,
            poller=None,
            forced_sig=signal.SIGTERM,
            state=state,
            cancel_ack_fn=cancel_ack_fn,
        )
        raise

    if cancel_sig != 0 and (state["kill_sent"] or state["leader_rc"] == 0):
        return 128 + cancel_sig
    return state["leader_rc"]


def finalize_outcome(rc, leak_detected, cleanup_fn, wakeup_drain=None):
    if wakeup_drain is None:
        wakeup_drain = drain_wakeup
    try:
        cleanup_fn()
    finally:
        wakeup_drain()
    if leak_detected:
        return ("exit", 1)
    if cancel_sig != 0:
        return ("cancel", 128 + cancel_sig)
    return ("exit", rc)


def run_inner_mode(argv, supervise_fn=None):
    if supervise_fn is None:
        supervise_fn = supervise_one
    sep = argv.index("--")
    meta = argv[:sep]
    cmd = argv[sep + 1:]
    mode, uid_s, gid_s, depth_s, ip_bin, helper_bin, arg1, arg2, arg3, arg4 = meta
    uid = int(uid_s)
    gid = int(gid_s)
    try:
        cur_depth = parse_depth(depth_s)
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {exc}; refusing to run\n")
        return ("exit", 2)

    install_signal_wakeup()
    enable_subreaper()

    session_dir = ""
    own_session_dir = False
    my_anc_dir = ""
    marker_records = []
    cleaned = False

    def cleanup():
        nonlocal cleaned
        if cleaned:
            return
        cleaned = True
        cleanup_descendant_markers(marker_records)
        if my_anc_dir:
            shutil.rmtree(my_anc_dir, ignore_errors=True)
        if own_session_dir and session_dir:
            shutil.rmtree(session_dir, ignore_errors=True)

    rc = 0
    leak_detected = False
    try:
        if mode == "userns":
            owner_uid = os.getuid()
            caller_path, caller_home = arg1, arg2
            prev_anc_list = []
            try:
                if cur_depth == 0:
                    tmp_base = os.path.abspath(os.environ.get("TMPDIR") or "/tmp")
                    session_dir = os.path.abspath(tempfile.mkdtemp(prefix="ohmynet-ns-run-sess.", dir=tmp_base))
                    own_session_dir = True
                else:
                    cand = os.environ.get("NS_RUN_SESSION_DIR", "")
                    raw_anc = os.environ.get("NS_RUN_ANCESTORS", "")
                    if not cand or not os.path.isabs(cand) or not validate_session_dir(cand, owner_uid):
                        raise ValueError(f"missing or invalid inherited NS_RUN_SESSION_DIR {cand!r} at depth {cur_depth}")
                    prev_anc_list = parse_ancestors(raw_anc, cur_depth)
                    session_dir = cand
                my_anc_dir = create_ancestor_dir(session_dir, MY_TOKEN, owner_uid)
                marker_records = create_descendant_markers(session_dir, prev_anc_list, owner_uid)
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"ERROR: failed to initialize userns coordination state: {exc}; refusing to run\n")
                return finalize_outcome(2, False, cleanup)

            next_anc = ",".join(prev_anc_list + [MY_TOKEN])
            owner_token = MY_TOKEN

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
            inner_script_path, env_file, session_dir, owner_token = arg1, arg2, arg3, arg4
            # 特权阶段绝不打开 env_dir 内任何文件（含 child.env）；非秘密协调路径与令牌经可信参数通道传入并在启动前强校验。
            if not validate_ancestor_dir(session_dir, owner_token, owner_uid):
                sys.stderr.write(
                    "ERROR: invalid or missing rootns session coordination metadata; refusing to run\n"
                )
                return finalize_outcome(2, False, cleanup)
            child_env = {"PATH": TRUSTED_PATH}
            child_cmd = [
                helper_bin, f"--reuid={uid}", f"--regid={gid}", "--init-groups", "--",
                "/usr/bin/env", "-i", "--", "NS_RUN_INNER_MODE=exec_child",
                "/bin/bash", inner_script_path, "--__ns_run_exec_child__", env_file, "--",
            ] + cmd
        else:
            sys.stderr.write(f"ERROR: unknown inner mode '{mode}'\n")
            return finalize_outcome(2, False, cleanup)

        drain_wakeup()
        if cancel_sig != 0:
            return finalize_outcome(128 + cancel_sig, False, cleanup)

        baseline = read_tx_packets(ip_bin)
        if baseline is None:
            return finalize_outcome(1, False, cleanup)
        sys.stdout.write(f"LEAK-BASELINE tx_packets={baseline}\n")
        sys.stdout.flush()

        drain_wakeup()
        if cancel_sig == 0:
            if supervise_fn is supervise_one and marker_records:
                rc = supervise_fn(
                    child_cmd,
                    child_env,
                    GRACE_SEC,
                    session_dir,
                    owner_token,
                    owner_uid,
                    cancel_ack_fn=lambda: acknowledge_descendant_markers(marker_records, owner_uid),
                )
            else:
                rc = supervise_fn(child_cmd, child_env, GRACE_SEC, session_dir, owner_token, owner_uid)
        else:
            rc = 128 + cancel_sig

        after = read_tx_packets(ip_bin)
        if after is None:
            return finalize_outcome(1, False, cleanup)
        delta = after - baseline
        sys.stdout.write(f"LEAK-AFTER tx_packets={after} delta={delta}\n")
        sys.stdout.flush()

        if delta != 0:
            sys.stderr.write(
                f"ERROR: network leak detected on d0: {delta} outbound packet(s) transmitted "
                f"(baseline={baseline}, after={after})\n"
            )
            leak_detected = True

        return finalize_outcome(rc, leak_detected, cleanup)
    except BaseException:
        cleanup()
        raise


def run_rootns_outer(argv, supervise_fn=None, mkdtemp_fn=None, enable_subreaper_fn=None, sudo_bin_override=None):
    if supervise_fn is None:
        supervise_fn = supervise_one
    if mkdtemp_fn is None:
        mkdtemp_fn = tempfile.mkdtemp
    if enable_subreaper_fn is None:
        enable_subreaper_fn = enable_subreaper

    sep = argv.index("--")
    meta = argv[:sep]
    cmd = argv[sep + 1:]
    script_path, uid_s, gid_s, depth_s = meta
    uid = int(uid_s)
    gid = int(gid_s)
    try:
        cur_depth = parse_depth(depth_s)
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {exc}; refusing to run\n")
        return ("exit", 2)

    install_signal_wakeup()
    enable_subreaper_fn()

    sudo_bin = sudo_bin_override if sudo_bin_override is not None else shutil.which("sudo")
    if not sudo_bin:
        sys.stderr.write("ERROR: OHMYNET_NS_RUN_ALLOW_SUDO=1 was set, but sudo is unavailable; refusing to run on host network\n")
        return ("exit", 1)

    caller_path = os.environ.get("PATH", "")
    env_dir = ""
    session_dir = ""
    own_session_dir = False
    my_anc_dir = ""
    marker_records = []
    cleaned = False

    def cleanup():
        nonlocal cleaned
        if cleaned:
            return
        cleaned = True
        cleanup_descendant_markers(marker_records)
        if my_anc_dir:
            shutil.rmtree(my_anc_dir, ignore_errors=True)
        if env_dir:
            shutil.rmtree(env_dir, ignore_errors=True)
        if own_session_dir and session_dir:
            shutil.rmtree(session_dir, ignore_errors=True)

    try:
        probe_cmd = [sudo_bin, "-n", "--", "/usr/bin/env", "-i", "--", f"PATH={TRUSTED_PATH}", "unshare", "-n", "true"]
        probe_rc = supervise_fn(probe_cmd, os.environ.copy(), GRACE_SEC, "", "", uid, quiet_io=True)
        drain_wakeup()
        if cancel_sig != 0:
            return finalize_outcome(128 + cancel_sig, False, cleanup)
        if probe_rc != 0:
            sys.stderr.write(
                "ERROR: unable to create isolated network namespace "
                "(unprivileged 'unshare -rn' failed and 'sudo -n unshare -n' is unavailable); "
                "refusing to run on host network\n"
            )
            return finalize_outcome(1, False, cleanup)

        prev_anc_list = []
        try:
            if cur_depth == 0:
                tmp_base = os.path.abspath(os.environ.get("TMPDIR") or "/tmp")
                # 直接使用 tempfile.mkdtemp（O_CREAT|O_EXCL，0700）并固定绝对路径，避免子作业切换 cwd 后路径失效。
                env_dir = os.path.abspath(mkdtemp_fn(prefix="ohmynet-ns-run.", dir=tmp_base))

                drain_wakeup()
                if cancel_sig != 0:
                    return finalize_outcome(128 + cancel_sig, False, cleanup)

                session_dir = os.path.abspath(mkdtemp_fn(prefix="ohmynet-ns-run-sess.", dir=tmp_base))
                own_session_dir = True
            else:
                cand = os.environ.get("NS_RUN_SESSION_DIR", "")
                raw_anc = os.environ.get("NS_RUN_ANCESTORS", "")
                if not cand or not os.path.isabs(cand) or not validate_session_dir(cand, uid):
                    raise ValueError(f"missing or invalid inherited NS_RUN_SESSION_DIR {cand!r} at depth {cur_depth}")
                prev_anc_list = parse_ancestors(raw_anc, cur_depth)
                session_dir = cand
                # 嵌套调用复用顶层已验证可写的会话父目录作为运行器临时基目录，不依赖子作业当前 cwd 下的相对 TMPDIR。
                tmp_base = os.path.dirname(session_dir.rstrip("/") or "/")
                env_dir = os.path.abspath(mkdtemp_fn(prefix="ohmynet-ns-run.", dir=tmp_base))

                drain_wakeup()
                if cancel_sig != 0:
                    return finalize_outcome(128 + cancel_sig, False, cleanup)

            my_anc_dir = create_ancestor_dir(session_dir, MY_TOKEN, uid)
            marker_records = create_descendant_markers(session_dir, prev_anc_list, uid)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"ERROR: failed to initialize rootns coordination state: {exc}; refusing to run\n")
            return finalize_outcome(2, False, cleanup)

        next_anc = ",".join(prev_anc_list + [MY_TOKEN])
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
            fd = os.open(env_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                write_all(fd, payload)
            finally:
                os.close(fd)
        except OSError as exc:
            sys.stderr.write(f"ERROR: failed to write private child environment file: {exc}; refusing to run\n")
            return finalize_outcome(1, False, cleanup)
        finally:
            os.umask(old_umask)

        drain_wakeup()
        if cancel_sig != 0:
            return finalize_outcome(128 + cancel_sig, False, cleanup)

        # 非秘密协调路径与令牌直接经可信参数传入内层，避免特权阶段打开 env_dir 内任何文件，且无损支持任意合法 POSIX 路径。
        sudo_cmd = [
            sudo_bin, "-n", "--", "/usr/bin/env", "-i", "--",
            f"PATH={TRUSTED_PATH}", "NS_RUN_INNER_MODE=rootns",
        ]
        if cur_depth > 0:
            sudo_cmd.append(f"NS_RUN_DEPTH={cur_depth}")
        sudo_cmd.extend([
            "unshare", "-n", "/bin/bash", script_path, "--__ns_run_inner__",
            "rootns", str(uid), str(gid), env_file, session_dir, MY_TOKEN, "--",
        ])
        sudo_cmd.extend(cmd)

        if supervise_fn is supervise_one and marker_records:
            rc = supervise_fn(
                sudo_cmd,
                os.environ.copy(),
                ROOTNS_WRAPPER_GRACE_SEC,
                session_dir,
                MY_TOKEN,
                uid,
                cancel_ack_fn=lambda: acknowledge_descendant_markers(marker_records, uid),
            )
        else:
            rc = supervise_fn(sudo_cmd, os.environ.copy(), ROOTNS_WRAPPER_GRACE_SEC, session_dir, MY_TOKEN, uid)
        return finalize_outcome(rc, False, cleanup)
    except BaseException:
        cleanup()
        raise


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


if __name__ == "__main__":
    main()
__NS_RUN_SUPERVISOR_PY__

parse_and_validate_depth() {
  local raw="${NS_RUN_DEPTH-0}"
  case "${raw}" in
    ''|0)
      REPLY=0
      ;;
    1)
      REPLY=1
      ;;
    2)
      REPLY=2
      ;;
    *)
      echo "ERROR: invalid or unsupported NS_RUN_DEPTH '${raw}' (supported: 0, 1, 2); refusing to run" >&2
      exit 2
      ;;
  esac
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

  local ip_bin python_bin helper_bin arg1="" arg2="" arg3="" arg4=""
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
    if [ "$#" -lt 5 ]; then
      echo "ERROR: malformed rootns invocation" >&2
      exit 2
    fi
    arg2=$1
    arg3=$2
    arg4=$3
    shift 3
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

  exec "${python_bin}" -I -c "${SUPERVISOR_PY}" \
    inner "${mode}" "${uid}" "${gid}" "${cur_depth}" "${ip_bin}" "${helper_bin}" "${arg1}" "${arg2}" "${arg3}" "${arg4}" -- "$@"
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

exec "${python_bin}" -I -c "${SUPERVISOR_PY}" \
  rootns-outer "${script_path}" "${caller_uid}" "${caller_gid}" "${cur_depth}" -- "$@"
