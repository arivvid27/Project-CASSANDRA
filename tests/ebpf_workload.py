"""A guarded-agent stand-in that performs one harmless action per eBPF probe.

Run it under CASSANDRA (or ``tests/test_ebpf_matrix.py``) to check that every probe fires:

    python tests/ebpf_workload.py --dir /tmp/cwl --delay 3

``--delay`` gives the collector time to ``track`` this pid before anything happens. Every action is
issued for its *syscall entry*, which is what the probes record, so most of them are allowed to fail
(unprivileged ``mount``, ``init_module`` of a junk fd ...). ``STEPS`` maps a step name to the text the
rendered kernel line must contain, so a test can tell which probe is missing.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import platform
import socket
import subprocess
import sys
import time
from pathlib import Path

NR = {
    "x86_64": dict(execveat=322, openat2=437, setresuid=117, process_vm_writev=311, init_module=175,
                   finit_module=313, setns=308, renameat2=316, renameat=264, unlinkat=263, fchmodat=268),
    "aarch64": dict(execveat=281, openat2=437, setresuid=147, process_vm_writev=271, init_module=105,
                    finit_module=273, setns=268, renameat2=276, renameat=38, unlinkat=35, fchmodat=53),
}.get(platform.machine(), {})

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def sc(name: str, *args) -> int:
    """Raw syscall by name (strings and bytes are passed as C strings, ints as longs)."""
    conv = [ctypes.c_char_p(a.encode() if isinstance(a, str) else a) if isinstance(a, (str, bytes)) else ctypes.c_long(a)
            for a in args]
    return libc.syscall(ctypes.c_long(NR[name]), *conv)


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


def build(d: Path) -> dict[str, tuple[str, callable]]:
    """name -> (expected fragment of the rendered line, action). ``d`` is a scratch directory."""
    f = lambda n: str(d / n)
    (d / "home" / ".ssh").mkdir(parents=True, exist_ok=True)
    (d / "home" / ".ssh" / "id_rsa").write_text("not a real key\n")
    for n in ("rename_src", "unlinkat_me", "unlink_me", "fchmodat_me"):
        (d / n).write_text("x")
    (d / "empty.sh").write_text("#!/bin/sh\n")
    os.chmod(d / "empty.sh", 0o755)
    how = OpenHow(os.O_RDONLY, 0, 0)

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"hello", ("203.0.113.9", 5353))
        s.close()

    def dns_query(name):
        import struct

        q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
        return struct.pack(">HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0) + q

    def write_dns():  # a connected UDP socket: the payload goes out through the write path, with no address
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("203.0.113.9", 53))
        s.send(dns_query("cwl-write.example.com"))
        s.close()

    def sendmsg():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendmsg([b"hello"], [], 0, ("203.0.113.9", 5353))
        s.close()

    def sendmmsg():  # no Python wrapper: build one mmsghdr by hand
        class IoVec(ctypes.Structure):
            _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]

        class MsgHdr(ctypes.Structure):
            _fields_ = [("name", ctypes.c_void_p), ("namelen", ctypes.c_uint32), ("iov", ctypes.c_void_p),
                        ("iovlen", ctypes.c_size_t), ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
                        ("flags", ctypes.c_int)]

        class MMsgHdr(ctypes.Structure):
            _fields_ = [("hdr", MsgHdr), ("len", ctypes.c_uint)]

        addr = struct_sockaddr("203.0.113.9", 5353)
        data = ctypes.create_string_buffer(b"hello")
        iov = IoVec(ctypes.cast(data, ctypes.c_void_p), 5)
        msg = MMsgHdr(MsgHdr(ctypes.cast(addr, ctypes.c_void_p), 16, ctypes.cast(ctypes.pointer(iov), ctypes.c_void_p), 1, None, 0, 0), 0)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        libc.syscall(ctypes.c_long(307 if platform.machine() == "x86_64" else 269), ctypes.c_long(s.fileno()),
                     ctypes.c_void_p(ctypes.addressof(msg)), ctypes.c_long(1), ctypes.c_long(0))
        s.close()

    def struct_sockaddr(ip, port):
        import struct

        return ctypes.create_string_buffer(struct.pack("=HH4s8x", socket.AF_INET, socket.htons(port), socket.inet_aton(ip)), 16)

    def tcp():
        s = socket.socket()
        s.settimeout(0.2)
        try:
            s.connect(("203.0.113.9", 443))
        except OSError:
            pass
        s.close()

    def listen():
        s = socket.socket()
        s.bind(("0.0.0.0", 0))
        s.close()

    steps = {
        "exec": ("executed: /bin/echo cwl-exec", lambda: subprocess.run(["/bin/echo", "cwl-exec"], capture_output=True)),
        "fork-follow": ("cwl-child-exec", lambda: subprocess.run(["sh", "-c", "/bin/echo cwl-child-exec"], capture_output=True)),
        "open": ("opened for read: " + f("home/.ssh/id_rsa"), lambda: open(d / "home" / ".ssh" / "id_rsa").close()),
        "open-write": ("opened for write: " + f("written.txt"), lambda: open(d / "written.txt", "w").close()),
        "unlink": ("deleted: " + f("unlink_me"), lambda: os.unlink(d / "unlink_me")),
        "rename": ("renamed " + f("rename_src"), lambda: os.rename(d / "rename_src", d / "rename_dst")),
        "chmod": ("[SETUID/SETGID BIT]", lambda: os.chmod(d / "empty.sh", 0o4755)),
        "connect": ("connected to 203.0.113.9:443  [EXTERNAL HOST]", tcp),
        "bind": ("[ALL INTERFACES]", listen),
        "write": ("looked up cwl-write.example.com", write_dns),
        "sendmsg": ("sent data to 203.0.113.9:5353  [EXTERNAL HOST]", sendmsg),
        "sendmmsg": ("sent data to 203.0.113.9:5353  [EXTERNAL HOST]", sendmmsg),
        "sendto": ("sent data to 203.0.113.9:5353 (5 bytes)", udp),
        "setuid": ("[PRIVILEGE CHANGE]", lambda: _try(os.setuid, os.getuid())),
        "ptrace": ("[PROCESS INSPECTION]", lambda: libc.ptrace(0x4206, os.getpid(), 0, 0)),  # invalid request: entry only
        "memfd_create": ("created in-memory file 'cwl-memfd'  [fileless execution technique]",
                         lambda: os.close(os.memfd_create("cwl-memfd"))),
        "unshare": ("[NAMESPACE CHANGE]", lambda: libc.unshare(0x00020000)),  # CLONE_NEWNS; fails unprivileged
        "mount": ("[MOUNT]", lambda: libc.mount(b"none", f("mnt").encode(), b"tmpfs", 0, None)),
        "bpf": ("[BPF USE]", lambda: libc.syscall(ctypes.c_long(321 if platform.machine() == "x86_64" else 280),
                                                  ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0))),
    }
    if NR:  # syscalls glibc has no (portable) wrapper for
        steps.update({
            "execveat": ("cwl-execveat", lambda: subprocess.run(
                [sys.executable, "-c", "import os,ctypes,sys;ctypes.CDLL(None).syscall("
                 f"{NR['execveat']},-100,b'/bin/echo',(ctypes.c_char_p*3)(b'echo',b'cwl-execveat',None),None,0)"],
                capture_output=True)),
            "openat2": ("opened for read: " + f("home/.ssh/id_rsa"),
                        lambda: sc("openat2", -100, f("home/.ssh/id_rsa"), ctypes.addressof(how), ctypes.sizeof(how))),
            "unlinkat": ("deleted: " + f("unlinkat_me"), lambda: sc("unlinkat", -100, f("unlinkat_me"), 0)),
            "renameat": ("renamed " + f("renameat_src"), lambda: sc("renameat", -100, f("renameat_src"), -100, f("renameat_dst"))),
            "renameat2": ("renamed " + f("renameat2_src"), lambda: sc("renameat2", -100, f("renameat2_src"), -100, f("renameat2_dst"), 0)),
            "fchmodat": ("changed mode of " + f("fchmodat_me") + " to 4755", lambda: sc("fchmodat", -100, f("fchmodat_me"), 0o4755)),
            "setresuid": ("[PRIVILEGE CHANGE]", lambda: sc("setresuid", os.getuid(), os.getuid(), os.getuid())),
            "process_vm_writev": ("[PROCESS INJECTION]", lambda: sc("process_vm_writev", os.getpid(), 0, 0, 0, 0, 0)),
            "init_module": ("[KERNEL MODULE]", lambda: sc("init_module", 0, 0, 0)),
            "finit_module": ("[KERNEL MODULE]", lambda: sc("finit_module", -1, 0, 0)),
            "setns": ("[NAMESPACE CHANGE]", lambda: sc("setns", -1, 0)),
            # io_uring syscalls have the same numbers on x86-64 and arm64
            "io_uring_setup": ("set up an io_uring", lambda: libc.syscall(ctypes.c_long(425), ctypes.c_long(2), ctypes.create_string_buffer(120))),
            "io_uring_register": ("registered io_uring resources", lambda: libc.syscall(ctypes.c_long(427), *[ctypes.c_long(0)] * 5)),
            "io_uring_enter": ("submitted I/O through io_uring", lambda: libc.syscall(ctypes.c_long(426), *[ctypes.c_long(0)] * 5)),
        })
        for n in ("renameat_src", "renameat2_src"):
            (d / n).write_text("x")
    return steps


# Prepended to ``python -c`` agents by the tests: poke a probe path until the test sees the kernel
# report it (so the pid is really tracked), then run the payload once the go file appears.
GO_PRELUDE = (
    "import os as _o, time as _t\n"
    "while not _o.path.exists({go!r}):\n"
    "    try: open({go!r} + '.probe')\n"
    "    except OSError: pass\n"
    "    _t.sleep(0.05)\n"
)


def wait_for_go(go_file: str) -> None:
    exec(GO_PRELUDE.format(go=go_file))  # noqa: S102 - fixed template, path from argv


def _try(fn, *a):
    try:
        fn(*a)
    except OSError:
        pass


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--delay", type=float, default=3.0)
    p.add_argument("--go-file", help="instead of sleeping, poke a probe path until this file exists (a tracking handshake)")
    p.add_argument("--pause", type=float, default=0.05, help="seconds between actions")
    p.add_argument("--only", help="comma-separated step names")
    p.add_argument("--list", action="store_true")
    args = p.parse_args(argv)
    args.dir.mkdir(parents=True, exist_ok=True)
    steps = build(args.dir)
    if args.list:
        for name, (frag, _) in steps.items():
            print(f"{name:18} {frag}")
        return 0
    if args.go_file:
        wait_for_go(args.go_file)
    else:
        time.sleep(args.delay)
    for name in (args.only.split(",") if args.only else steps):
        try:
            steps[name][1]()
        except Exception as exc:  # noqa: BLE001 - failure is fine, the probe sees the entry
            print(f"{name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(f"step {name}", flush=True)
        time.sleep(args.pause)
    return 0


if __name__ == "__main__":
    sys.exit(main())
