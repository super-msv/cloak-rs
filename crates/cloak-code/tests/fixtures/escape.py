# Escape attempts, run inside the sandbox by tests/sandbox.rs.
# `python3 escape.py CHECK ARGS...` prints "ok", an errno name (EPERM...),
# or a number.
import ctypes
import errno
import fcntl
import os
import socket
import sys
import time


def attempt(f):
    try:
        r = f()
        return "ok" if r is None else str(r)
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
    except MemoryError:
        return "MemoryError"


def syscall(nr, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.syscall(nr, *args) < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def unix(path):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    s.close()


def read(path):
    with open(path, "rb") as f:
        f.read(16)


def forks(n):
    pids = []
    try:
        for _ in range(n):
            pid = os.fork()
            if pid == 0:
                time.sleep(5)
                os._exit(0)
            pids.append(pid)
    except OSError:
        pass
    for p in pids:
        os.kill(p, 9)
    return len(pids)


def ioctl(request):
    fd = os.open("/dev/null", os.O_RDWR)
    fcntl.ioctl(fd, request, b"x")


check, args = sys.argv[1], sys.argv[2:]
checks = {
    "unix": lambda: unix(args[0]),
    "abstract": lambda: unix("\0" + args[0]),
    "socket": lambda: socket.socket(int(args[0]), int(args[1]), int(args[2])).close(),
    "tcp": lambda: socket.create_connection(("127.0.0.1", int(args[0])), timeout=3).close(),
    "udp": lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(
        b"x", ("192.0.2.1", 53)
    ),
    "ioctl": lambda: ioctl(int(args[0])),
    "kill": lambda: os.kill(int(args[0]), 0),
    "read": lambda: read(args[0]),
    "syscall": lambda: syscall(int(args[0]), 0, 0, 0, 0),
    "tty": lambda: os.close(os.open("/dev/tty", os.O_RDWR)),
    "forks": lambda: forks(int(args[0])),
    "alloc": lambda: len(bytearray(int(args[0]))) and None,
}
print(attempt(checks[check]))
