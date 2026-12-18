"""The "not licensed" screen: the whole terminal flashes with a message in the middle.

It flashes at 1 Hz (two states of 0.5 s), well under the 3 Hz photosensitivity guideline, and
stops at any key. With no terminal (pipes, CI) it prints the message once and returns.
"""

from __future__ import annotations

import os
import select
import shutil
import sys
import time

from .license import CONTACT_LINES, Status, machine_hash

FRAME_S = 0.5
MAX_SECONDS = 60.0

_RED = "\x1b[41;97m"  # white on red
_WHITE = "\x1b[107;31m"  # red on white


def message_lines(status: Status) -> list[str]:
    machine = machine_hash()
    lines = [
        "CASSANDRA",
        "LICENSE REQUIRED",
        "",
        status.reason[:200],
        "",
        *CONTACT_LINES,
    ]
    if machine:
        lines += ["", f"machine id: {machine[:16]}  (cassandra --machine-id prints the full value)"]
    return lines


def plain_text(status: Status) -> str:
    return "\n".join(message_lines(status))


def _frame(lines: list[str], cols: int, rows: int, color: str) -> str:
    top = max((rows - len(lines)) // 2, 0)
    out = [color, "\x1b[H"]
    for r in range(rows):
        i = r - top
        text = lines[i] if 0 <= i < len(lines) else ""
        text = text[:cols]
        pad = max(cols - len(text), 0)
        out.append(" " * (pad // 2) + text + " " * (pad - pad // 2))
        if r < rows - 1:
            out.append("\r\n")
    return "".join(out)


def show(
    status: Status,
    stream=None,
    stdin=None,
    max_seconds: float = MAX_SECONDS,
    sleep=time.sleep,
    clock=time.monotonic,
) -> None:
    """Flash the lock screen until a key is pressed or ``max_seconds`` pass."""
    stream = stream or sys.stdout
    stdin = stdin if stdin is not None else sys.stdin
    lines = message_lines(status)
    try:
        interactive = stream.isatty() and stdin.isatty()
    except (AttributeError, ValueError):
        interactive = False
    if not interactive:
        print(plain_text(status), file=sys.stderr if stream is sys.stdout else stream)
        return

    import termios
    import tty

    fd = stdin.fileno()
    saved = termios.tcgetattr(fd)
    deadline = clock() + max_seconds
    try:
        tty.setcbreak(fd)
        stream.write("\x1b[?1049h\x1b[?25l")  # alternate screen, hide cursor
        flip = False
        while clock() < deadline:
            size = shutil.get_terminal_size((80, 24))
            stream.write(_frame(lines, size.columns, size.lines, _WHITE if flip else _RED))
            stream.flush()
            flip = not flip
            ready, _, _ = select.select([fd], [], [], FRAME_S)
            if ready:
                os.read(fd, 64)
                break
    finally:
        stream.write("\x1b[0m\x1b[?25h\x1b[?1049l")
        stream.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    print(plain_text(status), file=sys.stderr)
