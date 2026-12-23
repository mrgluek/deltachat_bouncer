"""Confinement of the sticker converter before it reads an untrusted file (Linux).

The libraries that parse the file (rlottie above all: a C++ renderer with a history of memory errors) must be
assumed exploitable, and the converter runs next to the bot's database and account keys. So, in this order:

- `drop_root`: a root converter becomes nobody (no capabilities, cannot signal or trace the bot);
- `restrict`: Landlock (read and execute the Python and system libraries, read the one work directory, write
  only /dev/null, no TCP) and seccomp (no socket of any kind, no io_uring, no ptrace, no signals to others,
  no change of any process's priority or CPUs, no shared memory or queues that would outlive it, no way out of
  its process group: the parent kills the group when the converter ends).

The result leaves the process through its stdout, so it needs no writable directory. Both restrictions are
inherited by ffmpeg. Only the standard library is used.
"""
import ctypes
import os
import platform
import struct
import sys

NOBODY = 65534

_SYS_CREATE_RULESET, _SYS_ADD_RULE, _SYS_RESTRICT_SELF = 444, 445, 446      # the same on x86_64 and aarch64
_PR_SET_SECCOMP, _PR_SET_NO_NEW_PRIVS = 22, 38

_EXECUTE, _WRITE_FILE, _READ_FILE, _READ_DIR = 1, 2, 4, 8
_TRUNCATE, _IOCTL_DEV = 1 << 14, 1 << 15
_FILE_RIGHTS = _EXECUTE | _WRITE_FILE | _READ_FILE | _TRUNCATE | _IOCTL_DEV

# seccomp: (AUDIT_ARCH, syscall numbers). The same list as the TG Bridge's converter.
_ARCH = {
    "x86_64": (0xC000003E, {"socket": 41, "connect": 42, "socketpair": 53, "kill": 62, "ptrace": 101,
                            "rt_sigqueueinfo": 129, "tkill": 200, "tgkill": 234, "rt_tgsigqueueinfo": 297,
                            "prlimit64": 302, "process_vm_readv": 310, "process_vm_writev": 311,
                            "pidfd_send_signal": 424, "io_uring_setup": 425, "pidfd_open": 434, "pidfd_getfd": 438,
                            "truncate": 76, "chmod": 90, "fchmod": 91, "fchmodat": 268, "fchmodat2": 452,
                            "shmget": 29, "semget": 64, "msgget": 68, "mq_open": 240, "memfd_create": 319,
                            "setsid": 112, "setpgid": 109, "setpriority": 141, "sched_setscheduler": 144,
                            "sched_setparam": 142, "sched_setattr": 314, "sched_setaffinity": 203, "ioprio_set": 251}),
    "aarch64": (0xC00000B7, {"ptrace": 117, "kill": 129, "tkill": 130, "tgkill": 131, "rt_sigqueueinfo": 138,
                             "socket": 198, "socketpair": 199, "connect": 203, "rt_tgsigqueueinfo": 240,
                             "prlimit64": 261, "process_vm_readv": 270, "process_vm_writev": 271,
                             "pidfd_send_signal": 424, "io_uring_setup": 425, "pidfd_open": 434, "pidfd_getfd": 438,
                             "truncate": 45, "fchmod": 52, "fchmodat": 53, "fchmodat2": 452,
                             "shmget": 194, "semget": 190, "msgget": 186, "mq_open": 180, "memfd_create": 279,
                             "setsid": 157, "setpgid": 154, "setpriority": 140, "sched_setscheduler": 119,
                             "sched_setparam": 118, "sched_setattr": 274, "sched_setaffinity": 122, "ioprio_set": 30}),
}
_DENIED = ("socket", "socketpair", "connect", "io_uring_setup", "ptrace", "process_vm_readv", "process_vm_writev",
           "kill", "tkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_open", "pidfd_getfd", "pidfd_send_signal",
           # Landlock does not cover these: truncate() by path before kernel 6.2, changing modes on any
           "truncate", "chmod", "fchmod", "fchmodat", "fchmodat2",
           # memory that RLIMIT_AS does not count and that stays after the process
           "shmget", "semget", "msgget", "mq_open", "memfd_create",
           # leaving the process group the parent kills, and slowing down the bot
           "setsid", "setpgid", "setpriority", "sched_setscheduler", "sched_setparam", "sched_setattr",
           "sched_setaffinity", "ioprio_set")


def drop_root() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        os.setgroups([])
        os.setgid(NOBODY)
        os.setuid(NOBODY)
    except OSError:
        pass          # no CAP_SETUID: Landlock and seccomp still apply


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def _landlock(libc, readable: list, writable: list) -> bool:
    abi = libc.syscall(ctypes.c_long(_SYS_CREATE_RULESET), None, ctypes.c_size_t(0), ctypes.c_uint(1))
    if abi < 1:
        return False
    handled = (1 << 13) - 1                     # every filesystem right of ABI 1
    if abi >= 2:
        handled |= 1 << 13                      # refer
    if abi >= 3:
        handled |= _TRUNCATE
    if abi >= 5:
        handled |= _IOCTL_DEV
    attr = struct.pack("Q", handled)
    if abi >= 4:
        attr += struct.pack("Q", 3)             # no TCP bind, no TCP connect (no rule allows either)
    if abi >= 6:
        attr += struct.pack("Q", 3)             # no signals or abstract sockets out of this process tree
    ruleset = libc.syscall(ctypes.c_long(_SYS_CREATE_RULESET), ctypes.create_string_buffer(attr, len(attr)),
                           ctypes.c_size_t(len(attr)), ctypes.c_uint(0))
    if ruleset < 0:
        return False
    try:
        rules = [(p, _EXECUTE | _READ_FILE | _READ_DIR) for p in readable]
        rules += [(p, _READ_FILE | _WRITE_FILE) for p in writable]
        for path, rights in rules:
            try:
                fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue                        # not on this system
            try:
                if not os.path.isdir(path):
                    rights &= _FILE_RIGHTS
                rule = ctypes.create_string_buffer(struct.pack("=Qi", rights & handled, fd), 12)
                if libc.syscall(ctypes.c_long(_SYS_ADD_RULE), ctypes.c_int(ruleset), ctypes.c_int(1), rule,
                                ctypes.c_uint(0)) != 0:
                    return False
            finally:
                os.close(fd)
        return libc.syscall(ctypes.c_long(_SYS_RESTRICT_SELF), ctypes.c_int(ruleset), ctypes.c_uint(0)) == 0
    finally:
        os.close(ruleset)


def _seccomp(libc) -> bool:
    machine = platform.machine().replace("arm64", "aarch64")
    if machine not in _ARCH:
        return False
    arch, nr = _ARCH[machine]
    load, jeq, jge, ret = 0x20, 0x15, 0x35, 0x06
    kill, deny, allow = 0x80000000, 0x00050000 | 1, 0x7FFF0000          # deny = EPERM
    program = [(load, 0, 0, 4), (jeq, 1, 0, arch), (ret, 0, 0, kill),
               (load, 0, 0, 0)]
    if machine == "x86_64":
        program += [(jge, 0, 1, 0x40000000), (ret, 0, 0, kill)]        # x32 numbers
    for name in _DENIED:
        if name in nr:          # aarch64 has no chmod, only fchmodat
            program += [(jeq, 0, 1, nr[name]), (ret, 0, 0, deny)]
    # tgkill only at itself (abort), prlimit64 only on itself (pid 0); args[0] is at offset 16
    for name, own in (("tgkill", os.getpid()), ("prlimit64", 0)):
        program += [(jeq, 0, 4, nr[name]), (load, 0, 0, 16), (jeq, 1, 0, own), (ret, 0, 0, deny), (ret, 0, 0, allow)]
    program.append((ret, 0, 0, allow))
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in program))

    class Fprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = Fprog(len(program), ctypes.cast(code, ctypes.c_void_p))
    return libc.prctl(_PR_SET_SECCOMP, ctypes.c_ulong(2), ctypes.byref(fprog), ctypes.c_ulong(0),
                      ctypes.c_ulong(0)) == 0


def restrict(readable: list) -> bool:
    """Confines this process (one thread: call it before any library starts threads). `readable` adds to the
    system and Python directories. True if both the filesystem and the network are closed."""
    if not sys.platform.startswith("linux"):
        return False
    libc = _libc()
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0),
                  ctypes.c_ulong(0)) != 0:
        return False
    paths = ["/usr", "/lib", "/lib64", sys.prefix, sys.base_prefix, sys.exec_prefix, "/etc/ld.so.cache",
             "/dev/urandom", "/proc/cpuinfo", "/proc/meminfo", "/sys/devices/system/cpu", *readable]
    files = _landlock(libc, paths, ["/dev/null"])
    calls = _seccomp(libc)
    return files and calls
