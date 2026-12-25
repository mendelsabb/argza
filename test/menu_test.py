"""Drives the interactive menu with real key presses in a pseudo-terminal and checks what a person would see.
Run inside a Linux container: test/menu.sh"""
import os, pty, sys, time, select, pyte, fcntl, termios, struct

BIN = sys.argv[1]
fails = []

def run(keys, settle=0.8):
    screen = pyte.Screen(100, 34); stream = pyte.ByteStream(screen); raw = b""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color")
        os.execv(BIN, ["argza"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 34, 100, 0, 0))
    def pump(t):
        nonlocal raw
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try: b = os.read(fd, 65536)
                except OSError: return
                raw += b; stream.feed(b)
    pump(1.5)
    for k in keys:
        os.write(fd, k); pump(settle)
    done = os.waitpid(pid, os.WNOHANG)[0] != 0
    if not done:
        os.kill(pid, 9); os.waitpid(pid, 0)
    return "\n".join(screen.display), raw, done

def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond: fails.append(name)

scr, raw, done = run([])
check("new server: set-up is suggested first", "❯ 3" in scr and "New here" in scr)
os.makedirs("/etc/argza", exist_ok=True)
open("/etc/argza/profile.conf", "w").write("cloud_firewall = no\n")
scr, raw, done = run([])
check("card shows health", "Health" in scr)
check("menu lists scan", "Scan this server" in scr)
check("first item selected", "❯ 1" in scr)

scr, raw, done = run([b"\x1b[B", b"\x1b[B"])
check("down arrow twice selects 3", "❯ 3" in scr)

scr, raw, done = run([b"5", b"\x1b[A"])
check("number jumps, up arrow moves back", "❯ 4" in scr)

scr, raw, done = run([b"q"])
check("q quits", done)
check("q restores the cursor", raw.rstrip().endswith(b"\x1b[?25h") or b"\x1b[?25h" in raw[-40:])

scr, raw, done = run([b"\x03"])
check("Ctrl-C quits", done)
check("Ctrl-C restores the cursor", b"\x1b[?25h" in raw[-40:])

scr, raw, done = run([b"1", b"\r"], settle=1.5)
check("1 + Enter runs a scan on a clean screen", "Server health" in scr and "Fix problems" not in scr)

sys.exit(1 if fails else 0)
