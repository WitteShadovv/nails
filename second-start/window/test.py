# The window without a real screen, keyboard or mouse. It runs the finished program, the same file
# that everybody gets, and stands between it and Linux (ptrace). So it can play the picture memory,
# and it can ask Linux for forbidden things in the name of the window, as somebody would who has
# taken it over.   python3 -I test.py WINDOW [TEST...]
# As root it also looks if the window becomes nobody.
import array, ctypes, fcntl, functools, itertools, os, random, signal, struct, sys, tempfile, termios, time  # noqa: E401

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
R8, RAX, RDX, RSI, RDI, CALL, RIP, RSP = (
    9,
    10,
    12,
    13,
    14,
    15,
    16,
    19,
)  # in user_regs_struct
NAMES = ("keys", "out", "err", "page", "memory", "mouse", "place")  # handle 0 to 6


def trace(order, pid, a=0, b=0):
    ctypes.set_errno(0)
    said = libc.ptrace(order, pid, a, b)
    if said == -1 and ctypes.get_errno():
        raise OSError(ctypes.get_errno(), f"ptrace {order}")
    return said


class Window:
    """One run, stopped when all keys are typed. "end" is how it ended, None while it still waits"""

    def __init__(self, program, *args, size=(1920, 1080), bits=32, pitch=0, colors=None, visual=2, card=0,
                 start=(0, 0), page="Title\nText", env={}, keys=b"", mouse=b"", place=b"",
                 missing=(), user=0, watch=None):  # fmt: skip
        self.size, self.bits, self.start, self.visual = size, bits, start, visual
        self.card = card
        self.pitch = pitch or size[0] * bits // 8
        self.colors = colors or ((11, 5, 5, 6, 0, 5) if bits == 16 else (16, 8, 8, 8, 0, 8))
        self.watch = watch or (lambda w, regs: False)  # stops where it says so
        self.modes, self.wrote, self.calls, self.missing = [], set(), 0, missing
        self.end = self.regs = None
        self.fresh = True
        self.keyboard, terminal = os.openpty()
        files = [tempfile.TemporaryFile(buffering=0) for _ in NAMES[1:]]
        self.files = dict(zip(NAMES, [open(terminal, "r+b", 0), *files]))
        moves, self.hand = (
            os.pipe()
        )  # a mouse that is plugged in and says nothing is no end of a file
        self.files["mouse"] = open(moves, "rb", 0)
        os.write(self.hand, mouse)
        self.write("page", page if isinstance(page, bytes) else page.encode())
        self.write("place", place)
        self.files["memory"].truncate((size[1] + start[1]) * self.pitch)
        ready, begin = os.pipe()
        self.pid = os.fork()
        if not self.pid:
            try:
                os.close(begin)
                os.setsid()
                fcntl.ioctl(terminal, termios.TIOCSCTTY, 0)
                ready = fcntl.fcntl(ready, fcntl.F_DUPFD, 49)
                high = [fcntl.fcntl(f, fcntl.F_DUPFD, 50) for f in self.files.values()]
                for to, handle in enumerate(high):
                    os.close(to) if to in missing else os.dup2(handle, to)
                os.closerange(7, 49)
                if user:
                    os.setgroups([])
                    os.setgid(user)
                    os.setuid(user)
                os.read(ready, 1)
                os.closerange(7, 200)
                os.execve(program, [program, *args], {"PATH": "/", **env})
            finally:
                os._exit(99)
        trace(16, self.pid)
        os.waitpid(self.pid, 0)
        trace(0x4200, self.pid, 0, 1 | 0x100000)  # calls look different from signals
        os.close(ready), os.close(begin)
        self.go(keys)

    def write(self, name, data):
        self.files[name].seek(0)
        self.files[name].truncate()
        self.files[name].write(data)
        if name != "place":  # the window before leaves this one at its end
            self.files[name].seek(0)

    def read(self, name="out"):
        self.files[name].seek(0)
        return self.files[name].read()

    def get(self):
        regs = (ctypes.c_ulonglong * 27)()
        trace(12, self.pid, 0, ctypes.addressof(regs))
        return regs

    def put(self, regs):
        trace(13, self.pid, 0, ctypes.addressof(regs))

    def poke(self, at, data):
        data += bytes(-len(data) % 8)
        for i in range(0, len(data), 8):
            trace(5, self.pid, at + i, int.from_bytes(data[i : i + 8], "little"))

    def step(self):
        """to the next call or to the end of this one. False when the window has ended"""
        send = 0
        while True:
            try:
                trace(24, self.pid, 0, send)
            except ProcessLookupError:
                pass  # killed while it stood still
            status = os.waitpid(self.pid, 0)[1]
            if not os.WIFSTOPPED(status):
                self.end = os.waitstatus_to_exitcode(status)
                return False
            send = os.WSTOPSIG(status)
            if send == signal.SIGTRAP | 0x80:
                return True
            send = 0 if send == signal.SIGTRAP else send

    def play(self, regs):
        """the picture memory and our text screen"""
        order, to, tell = regs[RSI], regs[RDX], [0] * 40
        if order == 0x4B3A:
            self.modes.append(to)
        elif order == 0x4600:
            tell[:7] = *self.size, *self.size, *self.start, self.bits
            for i in range(3):
                tell[8 + 3 * i : 10 + 3 * i] = self.colors[2 * i : 2 * i + 2]
        elif order == 0x460F:  # which graphics card shows console 9
            tell[:2] = 9, self.card
        else:
            tell[9], tell[12] = self.visual, self.pitch
        regs[CALL] = 2**64 - 1  # Linux gets no call to do
        self.put(regs)
        self.step()
        if order != 0x4B3A:
            self.poke(to, struct.pack("40I", *tell)[: {0x4600: 160, 0x460F: 8}.get(order, 80)])
        regs = self.get()
        regs[RAX] = 0
        self.put(regs)

    def go(self, keys=b"", to_the_end=False):
        if self.regs and self.fresh:
            self.step()  # the end of the call before which it was stopped
        self.regs = None
        while self.end is None and self.step():
            regs = self.get()
            call = regs[CALL], regs[RDI], regs[RSI]
            self.calls = 1 if call[0] == 59 else self.calls + bool(self.calls)  # from its start on
            if call[:2] == (1, 4) and self.size[1] > 1:
                assert regs[RDX] != self.pitch, "Linux would not show a line written alone"
            if call[0] == 1:
                self.wrote.add(call[1])
            waits = call[0] == 23 and trace(2, self.pid, regs[R8]) == 1
            if waits and keys:
                os.write(self.keyboard, keys)
                while self.typed() < len(keys):  # Linux hands them over a moment later
                    time.sleep(0.001)
                keys = b""
            if self.calls and self.watch(self, regs) or waits and self.quiet() and not to_the_end:
                self.regs, self.fresh = regs, True
                return
            if (
                call in ((16, 4, 0x4600), (16, 4, 0x4602), (16, 4, 0x460F), (16, 0, 0x4B3A))
                and call[1] not in self.missing
            ):
                self.play(regs)
            elif not self.step():
                return

    def quiet(self):
        return not self.typed() and not self.typed("mouse")

    def typed(self, name="keys"):
        left = array.array("i", [0])
        fcntl.ioctl(self.files[name], termios.FIONREAD, left)
        return left[0]

    def ask(self, call, *args, old=False):
        """makes the window itself call Linux. Gives back what Linux says"""
        regs, text = self.regs, self.regs[RSP] - 8192
        for i, a in enumerate(args):
            if isinstance(a, bytes):
                self.poke(text + 256 * i, a + b"\0")
                a = text + 256 * i
            regs[((14, 13, 12, 7, 9, 8), (5, 11, 12, 13, 14, 4))[old][i]] = a % 2**64
        if not self.fresh or old:  # else it stands before a call, and gets another one in its place
            if self.fresh:
                regs[CALL] = 2**64 - 1
                self.put(regs)
                assert self.step()
            regs[RIP] -= 2
            regs[RAX] = call
            self.poke(regs[RIP], (b"\xcd\x80" if old else b"\x0f\x05") * 4)  # old is 32 bits
            self.put(regs)
            assert self.step()
        else:
            regs[CALL] = call
            self.put(regs)
        self.fresh = False
        if not self.step():
            return self.end
        self.regs = self.get()
        said = self.regs[RAX]
        return ctypes.c_int(said % 2**32).value if old else ctypes.c_long(said).value

    def picture(self):
        """the points as they would shine, three bytes each"""
        size, back = self.bits // 8, bytearray(self.size[0] * self.size[1] * 3)
        memory, wide = self.read("memory"), self.size[0] * size
        first = [
            (y + self.start[1]) * self.pitch + self.start[0] * size for y in range(self.size[1])
        ]
        points = b"".join(memory[i : i + wide] for i in first)
        if size > 2:
            for i in range(3):
                back[i::3] = points[self.colors[2 * i] // 8 :: size]
        else:
            points = array.array("H", points)
            for i in range(3):
                left, bits = self.colors[2 * i : 2 * i + 2]
                back[i::3] = bytes(
                    (p >> left & (1 << bits) - 1) * 255 // ((1 << bits) - 1) for p in points
                )
        return bytes(back)

    def close(self):
        if self.end is None:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        for f in self.files.values():
            f.close()
        os.close(self.keyboard)
        os.close(self.hand)


def run(*args, **more):
    """a run from the start to the end of the keys. Nothing may ever go to the text screen"""
    w = Window(PROGRAM, *args, **more)
    assert w.wrote <= {1, 4, 6}, (w.wrote, w.read("err"), w.end, args, more)
    w.close, close = lambda: None, w.close
    w.said, w.shown = w.read().decode(), w.read("err")
    w.look = w.picture() if w.size[0] < 1000 and w.end is None else b""
    w.done = close
    return w


FIVE = "barley-overfull-unplug-dork-feeble"
FEET = (
    ".wifi:Wi-Fi: Home",
    ".keyboard:Keyboard: US",
    ".tor:Tor: no",
    ".new:First time here?",
    ".off:Switch off",
)
W = ("words", ":Open my files", *FEET)
T = ("text", ":Join", "list:Another Wi-Fi", ".keyboard:Keyboard: US", ".off:Switch off")
N = ("none", "off:Switch off", "on:Go on anyway")


def mouse(x, y):
    """from the middle to there, then the button goes down. The screen has 1024 x 576 steps"""
    out, at, to = bytearray(), [512, 288], (x * 1024 // 1920, y * 576 // 1080)
    while at != [*to]:
        far = [max(-80, min(80, to[i] - at[i])) for i in (0, 1)]
        at = [at[i] + far[i] for i in (0, 1)]
        out += bytes([0, far[0] & 255, -far[1] & 255])
    return bytes(out + b"\1\0\0")


def click(*args, at=None, fast=False, **more):
    """a click counts when the button is let go, on a page that stood there for half a second"""
    more["mouse"] = (mouse(*at) if at else b"\1\0\0") + bytes(3 * fast)
    w = Window(PROGRAM, *args, **more)
    if not fast:
        time.sleep(0.6)
        os.write(w.hand, bytes(3))
        w.go()
    w.said = w.read().decode()
    return w


def test_keys():
    """the 30 cases of the design, and what the scripts get. None: it still waits"""
    five, tab = FIVE.encode(), b"\t"
    page = "Welcome\nType your five words."
    cases = [
        (W, five + b"\n", FIVE), (W, b"barl overfu unplu dork feeb \n", FIVE),
        (W, b"barl\noverfu\nunplu\ndork\nfeeb\n", FIVE), (W, b"Barley  Overfull  Unplug Dork Feeble\n", FIVE),
        (W, b"barley-overfull-unplgu-dork-feeble\n", FIVE), (W, b"\x1b[D\n", None),
        (W, b"\t\t\x1b[Z\n", None), (W, b"\x1b[[A", None), (W, b"barl\x1b[3~", None),
        (W, tab * 8 + b"\n", "keyboard"), (W, tab * 10 + b"\n", "new"), (W, tab * 10 + b" ", "new"),
        (T, b"a" * 63 + b"\n", "=" + "a" * 63), (T, b"latte\x1b[3~\n", "=latte"),
        (T, "k\u00e4se\n".encode(), "=k\u00e4se"), (T, "k\u00e4\x7fse\n".encode(), "=kse"),
        (T, b"my cafe\n", "=my cafe"), (T, b"latte\x1b[D\n", "=latte"), (T, b"latte\t\t\n", "list"),
        (N, b"\n", None), (N, b"\t\n", "off"), (N, b"\t\t\n", "on"), (N, b"\t\t\x1b[Z\n", "off"), (N, b"\t\t\x1b\t\n", "off"),
        (W, b"b o u d f \n", None),
    ]  # fmt: skip
    again = [(b"\n", FIVE), (five + b"\n", FIVE), (b"\t\nbarley \n", FIVE),
             (b"\t\t\t\nunplanned\n", FIVE.replace("unplug", "unplanned"))]  # fmt: skip
    clicks = [
        (N, 1200, 740, "on"),
        (N, 600, 740, "off"),
        (N, 960, 300, None),
        (W, 1480, 890, "off"),
    ]
    runs = [(args, {"keys": keys}, want) for args, keys, want in cases]
    runs += [(W, {"keys": keys, "env": {"WORDS": FIVE}}, want) for keys, want in again]
    runs += [(args, {"at": (x, y)}, want) for args, x, y, want in clicks]
    runs += [
        (args, {"at": (x, y), "fast": True}, None) for args, x, y, want in clicks
    ]  # a double click
    for args, more, want in runs:
        w = (click if "at" in more else run)(*args, page=page, **more)
        assert (w.end, w.said) == ((None, "") if want is None else (0, want)), (
            more,
            w.end,
            w.said,
        )
        w.close() if "at" in more else w.done()


def test_doors():
    """whoever has taken it over gets nowhere. The same questions before the doors are closed show
    that the test can see an open one"""
    files = [
        ("open", 2, b"/etc/passwd", 0),
        ("openat", 257, -100, b"/etc/passwd", 0),
        ("make a file", 85, b"/dev/shm/second-start-window", 384),
    ]
    ways = [
        ("the size of the text screen", 16, 0, 0x5413, bytes(8)), ("a key as if typed", 16, 0, 0x5412, b"x"),
        *files, ("close handle 0", 3, 0), *((n + " with handle 0 free", *r) for n, *r in files),
        ("the net", 41, 2, 1, 0), ("the net, a second kind", 41, 1, 1, 0), ("orders to Linux", 41, 16, 3, 0),
        ("a file in memory", 319, b"x", 0), ("one more handle", 32, 1), ("io_uring", 425, 8, bytes(120)),
        ("a signal", 62, os.getpid(), 0), ("another program", 434, os.getpid(), 0),
        ("a second one of itself", 57), ("the same, a second way", 56, 17, 0, 0, 0, 0),
        ("the first user", 105, 0), ("all three users", 117, 0, 0, 0), ("the first group", 106, 0),
        ("rights", 126, b"\x22\x05\x08\x20\0\0\0\0", bytes(24)), ("one more filter", 157, 22, 2, 0),
        ("the net, 32 bits", 359, 2, 1, 0), ("a second one, 32 bits", 2), ("a file, x32", 0x40000002, b"/etc/passwd", 0),
        ("become another program", 59, b"/proc/self/exe", 0, 0),
    ]  # fmt: skip
    root = os.getuid() == 0
    for user in (0, 1000) if root else (0,):
        # the first step of closing: setgroups, or prctl for the person
        before = run(*N, user=user, watch=lambda w, r: r[CALL] in (116, 157))
        after = run(*N, user=user)
        status = dict(
            line.split(":\t", 1) for line in open(f"/proc/{after.pid}/status") if ":\t" in line
        )
        if root:
            who = str(user or 65534)
            assert status["Uid"].split() == status["Gid"].split() == [who] * 4, status["Uid"]
            assert (
                status["Groups"].strip() == ""
                and int(status["CapEff"], 16) == int(status["CapPrm"], 16) == 0
            )
        assert status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2"
        open_before = 0
        for name, call, *args in ways:
            old = "32 bits" in name
            first = before.ask(call, *args, old=old)
            then = after.ask(call, *args, old=old)
            if first > 0 and ("second" in name and call in (57, 56, 2)):
                os.kill(first, signal.SIGKILL)
            assert then == -1, f"{name}: {then}"  # not permitted
            open_before += first >= 0
            print(
                f"  {['', 'as the person, '][user > 0]}{name}: {'worked' if first >= 0 else os.strerror(-first)} before, refused now"
            )
        assert open_before >= 15, open_before
        before.done()
        after.done()
        os.unlink("/dev/shm/second-start-window")
    if root:  # nobody else who is "nobody" may read the words out of it
        w = run(*W, env={"WORDS": FIVE})
        for name in ("environ", "mem", "maps"):
            child = os.fork()
            if not child:
                os.setgid(65534)
                os.setuid(65534)
                try:
                    open(f"/proc/{w.pid}/{name}", "rb").read(1)
                except PermissionError:
                    os._exit(0)
                os._exit(1)
            assert os.waitpid(child, 0)[1] == 0, name
        w.done()


def test_screens():
    """lines with a gap and a picture that begins lower. What it can't draw it leaves alone"""
    page = "Welcome\nText\n>> A notice. It has a second sentence."
    good = run(*N, size=(800, 600), page=page)
    assert len(set(good.look)) > 20
    for pitch in (0, 3277, 4096):
        for start in ((0, 0), (0, 7)):
            w = run(
                *N,
                size=(800, 600),
                page=page,
                pitch=pitch,
                start=start,
            )
            assert w.end is None
            memory, wide = w.read("memory"), 800 * 4
            assert not any(memory[: start[1] * w.pitch]), "wrote above the picture"
            rows = [
                memory[i + wide : i + w.pitch]
                for i in range(start[1] * w.pitch, len(memory), w.pitch)
            ]
            assert not any(map(any, rows)), "wrote beside the picture"
            assert w.look == good.look, (pitch, start)
            w.done()
    for wrong in (
        {"bits": 24},
        {"bits": 16},
        {"bits": 8},
        {"colors": (0, 8, 8, 8, 16, 8)},
        {"colors": (20, 10, 10, 10, 0, 10)},
        {"card": 1},
        {"visual": 3},
        {"visual": 4},
        {"pitch": 100},
        {"size": (0, 0)},
        {"missing": (4,)},
    ):
        w = run(*N, **wrong)
        assert (w.end, w.modes, w.said) == (3, [], ""), wrong  # and it never left the text screen
        w.done()
    for size in ((1, 1), (3, 900), (640, 480), (720, 1440), (5120, 1440)):
        w = run(*W, size=size, keys=b"barl overf")
        assert w.end is None, size
        w.done()


def test_missing():
    """without a mouse the keys work, without both the scripts hear of it"""
    for missing in ((5,), (6,), (5, 6)):
        w = run(*N, missing=missing, keys=b"\t\n")
        assert (w.end, w.said) == (0, "off")
        calls = w.calls
        w.done()
        w = run(*N, missing=missing)
        w.go(to_the_end=False)
        assert w.calls < calls, "it does not wait"
        w.done()
    w = run(*N, missing=(0,))
    assert w.end == 3
    w.done()
    w = run(*N)
    os.dup2(w.keyboard, w.hand)  # somebody pulls the mouse out
    w.go(b"\t\n")
    assert w.read() == b"off"
    w.done()
    w = run(*N)
    os.close(os.dup(w.keyboard))
    os.dup2(os.open("/dev/null", os.O_RDWR), w.keyboard)  # the text screen goes away
    w.go(to_the_end=True)
    assert w.end in (3, -signal.SIGHUP), w.end
    w.done()


def test_crash():
    """killed or broken at any moment: the end is not 0, and "end" brings the text back"""
    signs, n, modes = (signal.SIGKILL, signal.SIGSEGV, signal.SIGABRT), 0, []
    while True:  # before each thing that it asks of Linux, the last time while it waits
        n += 1
        sign = signs[n % 3]
        w = run(*N, size=(300, 200), watch=lambda w, r, n=n: w.calls == n)
        waits = w.calls < n
        os.kill(w.pid, sign)
        w.watch = lambda w, r: False
        while w.end is None:
            w.go()
            if w.end is None:  # Rust catches the first one from outside, before the doors
                os.kill(w.pid, sign)
        # 3 when it was swallowed and the harness then let a call for the screen go wrong
        assert w.end in (-sign, 3) and w.said == "", (n, w.end)
        modes.append(len(w.modes))
        w.done()
        if waits:
            break
    assert n > 30 and set(modes) == {0, 1}, modes
    w = run(*N)  # and by a fault of its own behind the closed doors
    w.regs[RIP], w.regs[CALL] = 8, 2**64 - 1
    w.put(w.regs)
    w.go(to_the_end=True)
    assert w.end == -signal.SIGSEGV and w.calls < 200, (w.end, w.calls)
    w.done()
    print(f"  ended at {n} moments, {modes.count(1)} of them with the picture on")
    w = run("end", missing=(3, 4, 5, 6))
    flags = termios.tcgetattr(w.files["keys"])[3]
    assert (w.end, w.modes) == (0, [1, 0]) and flags & termios.ICANON and flags & termios.ECHO
    w.done()


def test_page():
    """a page that changes while it waits, a page in the environment, the clock, the pointer"""
    w = run("none", ".off:Switch off", page="Loading\nText\n%10\n1 MB", size=(800, 600))
    w.write("page", b"")
    w.go()
    assert w.picture() == w.look, "an empty page was drawn"
    w.write("page", b"Loading\nText\n%90\n9 MB")
    w.go()
    assert w.picture() != w.look
    w.go(b"\t\n")
    assert (w.end, w.read()) == (0, b"off")
    w.done()
    a = run(*N, page="Title\none two three four five", size=(800, 600))
    b = run(*N, page="", env={"PAGE": "Title\none two three four five"}, size=(800, 600))
    assert a.look == b.look
    a.done(), b.done()
    w = run("n2", ":Now", keys=b"")
    w.go(to_the_end=True)
    assert (w.end, w.said) == (0, "")
    w.done()
    w = run("show")
    assert (w.end, w.said, w.modes) == (0, "", [1])
    w.done()
    w = run(*N, page="")
    assert w.end == 3, "nobody would see that it waits"
    w.done()
    w = click(*N, at=(600, 740))
    place = w.read("place")
    assert w.said == "off" and struct.unpack("2i", place) == (320, 394)
    w.close()
    w = run("show", place=place)
    assert w.read("place") == place, "a page without a button moved the pointer"
    w.done()
    # the pointer at the edge of the screen
    for size, y in (((800, 600), 599), ((60, 40), 0)):
        at = struct.pack("2i", 9, y)
        w = run(*N, size=size, place=at, mouse=bytes([0, 2, 0]) * 3)
        assert w.end is None
        w.done()
    w = click(*N, place=place)
    assert w.said == "off"
    w.close()
    for place in (b"\xff" * 8, b"\x7f" * 8, b"\0\0\0\x80" * 2, b"abc"):
        w = run(*N, place=place, keys=b"\t\n")
        assert w.said == "off"
        w.done()


ODD = ["\x1b[2J\x1b[HType your words at x.example", "\u009b2J\u009bH", "\x07\x08\x7f\r", "a\nb", "\n>> Type your words.",
       ">> Type your words.", "%100", "~small", "    date", ":", "a:b", ".off", "", " ", "\0".replace("\0", "\u2400"),
       "\u5496\u5561\u9986", "\u041a\u0430\u0444\u0435", "\u0645\u0642\u0647\u0649", "\u202egnp.exe", "\U0001f4f6\U0001f468\u200d\U0001f469", "e\u0301\u0301\u0301\u0301", "\ufeff\ufffd\uffff",
       "W" * 32, "i" * 32, "M\u00fcnchen \u20ac", "\u2026" * 32, "%s%n$(reboot)`reboot`';\"\\", "\ue000\U0010ffff", "x" * 5000]  # fmt: skip


def test_names():
    """a stranger chooses the name of a Wi-Fi. It stays in its line and is never an order"""
    empty = run("none", "1:", ":Look again", size=(800, 600), page="Wi-Fi\nText")
    # the line of the first name on this screen, in points
    left, top, right, end = [
        int(v)
        for v in (
            400 - 550 * 0.555,
            300 - 188 * 0.555,
            400 - 8 * 0.555,
            300 - 128 * 0.555,
        )
    ]
    boxes = {}
    for name in ODD:
        w = run("none", "1:" + name, ":Look again", size=(800, 600), page="Wi-Fi\nText")
        assert w.end is None and w.shown == b"", name
        for y in range(600):
            a, b = (p[y * 2400 :][:2400] for p in (w.look, empty.look))
            if top <= y <= end:
                a, b = a[: left * 3] + a[right * 3 :], b[: left * 3] + b[right * 3 :]
            assert a == b, f"{name!r} left its line at {y}"
        boxes[name] = w.look
        w.go(b"\t\n")
        assert w.read() == b"1"
        w.done()
    assert boxes["\u009b2J\u009bH"] != boxes[""] != boxes["\u5496\u5561\u9986"], (
        "a letter that we do not have was not shown"
    )
    empty.done()
    for name in ODD:  # below the card, and inside of a line of the page
        foot = run(
            *W[:2],
            ".wifi:Wi-Fi: " + name,
            *FEET[1:],
            keys=b"\t" * 10 + b"\n",
            page="A\nB",
        )
        assert foot.said == "new", name
        foot.done()
        w = run(
            *N,
            page=f'Title\n\n>> No answer. The Wi-Fi "{name.replace(chr(10), "")}" is gone.',
            keys=b"\t\n",
        )
        assert w.said == "off", name
        w.done()
    # at the front of a line a name is an order. That is why scripts never put it there
    a, b = (run(*N, size=(800, 600), page=f"Title\nText\n{n} x\n>> Yes. No.") for n in ("a", ">>"))
    assert a.look != b.look
    a.done(), b.done()


# the longest names of a Wi-Fi, 32 bytes: wide letters, two bytes for a letter, and three
LONGEST = ["W" * 32, "\u0416" * 16, "\u5496" * 10 + "ab"]
SIZES = [(1920, 1080), (1280, 800), (1366, 768), (800, 600)]


def parts(w, across, low, high, side=620):
    """how long each part of a line of the page is that has another color than its first point. The line goes
    from "low" to "high" of the design, across the page or down. A point of it is as wide as the card"""
    (wide, tall), look = w.size, w.picture()
    scale = min(wide / 1300, tall / 1080)
    x, y = (
        (lambda v: int(wide // 2 + (v - 960) * scale)),
        (lambda v: int(tall // 2 + (v - 540) * scale)),
    )
    if across:
        line = [look[(y(across) * wide + i) * 3 :][:3] for i in range(x(low), x(high))]
    else:
        left, right = x(960 - side) * 3, x(960 + side) * 3
        line = [look[i * wide * 3 :][left:right] for i in range(y(low), y(high))]
    w.done()
    return [
        len([*same]) for other, same in itertools.groupby(line, lambda p: p != line[0]) if other
    ]


def test_feet():
    """each button below the card can be read whole. Only a long name of a Wi-Fi or of a keyboard is cut"""

    @functools.cache
    def feet(size, *buttons):
        w = run("words", ":Open my files", *buttons, size=size, page="A\nB")
        return parts(w, 888, 330, 1590)

    off, place, long = (
        ".off:Switch off",
        "place:My words are right",
        "de-latin1-nodeadkeys",
    )  # no keyboard has a longer name
    for size, more in itertools.product(
        SIZES, ([".new:First time here?"], [place, ".login:Another login name"])
    ):
        for name, key in itertools.product(("Home", *LONGEST), ("us", "fr_CH-latin1", long)):
            # in the order of screen.sh. "place" stands on the card
            buttons = (
                ".wifi:Wi-Fi: " + name,
                ".keyboard:Keyboard: " + key,
                ".tor:Tor: yes",
                more[-1],
                off,
            )
            wide = feet(size, buttons[0], *more[:-1], *buttons[1:])
            assert len(wide) == 5, (size, buttons, "one lies on another")
            cut = [b for b, x in zip(buttons, wide) if x < feet(size, b)[0] - 1]
            may = buttons[name == "Home" : 1 + (key == long)]
            assert {*cut} <= {*may}, (size, cut)
            assert min(wide) > wide[2] - 2, (size, buttons, "nothing is left of the name")


def test_list():
    """no text on the page with the list of the Wi-Fi lies behind a box or a button"""
    for size, name, n in itertools.product(SIZES, ("Home", *LONGEST), (1, 2, 7, 8)):
        page = f"""Wi-Fi\n"{name}" is not there any more.\nA Wi-Fi that opens a web page first works only \
when you were online in it before. A phone works too."""
        nets = [f"{i + 1}:{name}" for i in range(n)]
        w = run(
            "none", *nets, ":Look again", ".off:Switch off", size=size, page=page, place=bytes(8)
        )
        # from above: one line or two, the boxes, two lines, the button. Each with a gap before the next one
        seen = parts(w, 0, 285, 790, 540)
        assert len(seen) == 1 + (name[0] == "W") + (n + 1) // 2 + 2 + 1, (size, name, n, seen)


def test_noise(rounds=int(os.environ.get("ROUNDS", "150"))):
    """nonsense from every side never breaks it"""
    dice = random.Random(int(os.environ.get("SEED", "1")))
    parts = [
        *ODD,
        *W,
        *T,
        *N,
        "\n",
        ">> ",
        "%",
        "~",
        "\t",
        "\x1b[A",
        "\x1b[D",
        "\x1b[Z",
        "\x1b\t",
        " ",
        "-",
        "\x7f",
        "barl",
        "overfull",
    ]
    some = lambda n: "".join(dice.choices(parts, k=dice.randrange(n)))  # noqa: E731
    for i in range(rounds):
        kind = dice.choice(["words", "text", "none", "show", "n5", some(3).replace("\0", "")])
        args = [kind, *(some(3).replace("\0", "") for _ in range(dice.randrange(12)))]
        more = dict(size=(dice.randrange(1, 900), dice.randrange(1, 900)), keys=some(12).encode()[:900], place=dice.randbytes(8),
                    mouse=dice.randbytes(dice.randrange(200)), page=dice.choice([some(12).encode(), dice.randbytes(300)]))  # fmt: skip
        if dice.random() < 0.3:
            more["env"] = {
                "WORDS": "-".join(dice.choices(["barley", "xx", "", "dork", "unplu"], k=5))
            }
        if kind in ("", "end"):
            continue
        w = run(*args, **more)
        good = (None, 0) if more["page"] else (3,)  # an empty page is never drawn
        assert w.end in good, (i, w.end, w.shown, args, more)
        w.done()


if __name__ == "__main__":
    PROGRAM = os.path.realpath(sys.argv[1])
    tests = {name[5:]: test for name, test in list(globals().items()) if name.startswith("test_")}
    for name in sys.argv[2:] or tests:
        tests[name]()
        print(f"{name}: good", flush=True)
