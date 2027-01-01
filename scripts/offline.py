"""Execute offline test binaries with socket operations denied on Linux.
The host-only filter is inherited by child processes, including after exec.
"""

import ctypes
import errno
import os
import resource
import signal
import stat
import subprocess
import sys

ALLOW = 0x7FFF0000
KILL_PROCESS = 0x80000000
DENIED = (
    "socket", "socketpair", "bind", "listen", "connect", "accept", "accept4",
    "sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg",
    "io_uring_setup",
)


def clean_descriptors():
    # Only the launcher runs this. Filtered tests may create their own pipes.
    upper = max(map(int, os.listdir("/proc/self/fd"))) + 1
    os.closerange(3, upper)
    for fd in range(3):
        try:
            mode = os.fstat(fd).st_mode
        except OSError as error:
            if error.errno == errno.EBADF:
                continue
            raise
        if stat.S_ISSOCK(mode):
            return False
    return True


def restrict():
    library = ctypes.CDLL("libseccomp.so.2")
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_rule_add.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint,
    ]
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    library.seccomp_release.restype = None
    handle = library.seccomp_init(ALLOW)
    if not handle:
        raise RuntimeError("Cannot allocate offline test filter")
    try:
        for name in DENIED:
            number = library.seccomp_syscall_resolve_name(name.encode())
            if number < 0 or library.seccomp_rule_add(handle, KILL_PROCESS, number, 0):
                raise RuntimeError(f"Cannot deny {name}")
        if library.seccomp_load(handle):
            raise RuntimeError("Cannot load offline test filter")
    finally:
        library.seccomp_release(handle)


def control():
    # Only attempt creation, never bind, connect or send data.
    command = [sys.executable, "-B", __file__, sys.executable, "-B", "-c"]
    positive = subprocess.run(command + ["import os; os.pipe()"], timeout=10)
    if positive.returncode != 0:
        return 1
    with open(os.devnull, "rb") as inherited:
        fd = inherited.fileno()
        probe = f"import os; raise SystemExit(os.path.exists('/proc/self/fd/{fd}'))"
        result = subprocess.run(command + [probe], pass_fds=(fd,), timeout=10)
        if result.returncode != 0:
            return 1
    for call in ("socket.socket()", "socket.socketpair()"):
        blocked = subprocess.run(command + ["import socket; " + call], timeout=10)
        if blocked.returncode != -signal.SIGSYS:
            return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--control"]:
        raise SystemExit(control())
    if not clean_descriptors():
        raise SystemExit(125)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    restrict()
    os.execv(sys.argv[1], sys.argv[1:])
