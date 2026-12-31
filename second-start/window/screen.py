# Drives the emulated laptop of tests.nix: it types into a shell of root over a wire, looks at the
# screen from outside, presses keys and moves the mouse.
#   python3 -I screen.py WINDOW KERNEL INITRD PYTHON FOLDER
import atexit, json, os, re, socket, subprocess, sys, time  # noqa: E401

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import window  # noqa: E402

program, kernel, initrd, python, folder = sys.argv[1:]
# with KVM Linux takes the mouse for one of VMware (vmport), and then no step of ours arrives
laptop = subprocess.Popen(
    f"qemu-system-x86_64 -M pc,accel=kvm:tcg,vmport=off -cpu max -m 1500 -nodefaults -vga std -nic none -no-reboot -display none "
    f"-serial stdio -qmp unix:q,server,nowait -kernel {kernel} -initrd {initrd} -append".split()
    + ["console=ttyS0 quiet panic=-1"], stdin=-1, stdout=-1, bufsize=0)  # fmt: skip
atexit.register(laptop.kill)


def sh(order, limit=900):
    """runs it in the laptop, gives back what it says"""
    laptop.stdin.write((order + '\necho "<END>$?"\n').encode())
    said, end = b"", time.time() + limit
    while not (done := re.search(rb"(.*)<END>(\d+)\r?\n", said, re.S)):
        assert time.time() < end, said
        said += laptop.stdout.read(4096)
    return done[1].decode(errors="replace").replace("\r", "").strip()


hello = b""
while b"READY" not in hello:
    hello += laptop.stdout.read(1)
for _ in range(600):
    if os.path.exists("q"):
        break
    time.sleep(0.1)
wire = socket.socket(socket.AF_UNIX)
wire.connect("q")
lines = wire.makefile("rw")
lines.readline()


def order(name, **more):
    lines.write(json.dumps({"execute": name, "arguments": more}) + "\n")
    lines.flush()
    while "return" not in (said := json.loads(lines.readline())):
        assert "error" not in said, said


order("qmp_capabilities")


def shot(name):
    time.sleep(1.5)
    order("screendump", filename=f"{folder}/{name}.ppm")
    data = open(f"{folder}/{name}.ppm", "rb").read()
    head = re.match(rb"P6\s(\d+) (\d+)\s255\s", data)
    return (int(head[1]), int(head[2])), data[head.end() :]


def press(*names):
    for name in names:
        order("send-key", keys=[{"type": "qcode", "data": key} for key in name.split("+")])
        time.sleep(0.25)


def move(x, y):
    order(
        "input-send-event",
        events=[{"type": "rel", "data": {"axis": a, "value": v}} for a, v in (("x", x), ("y", y))],
    )
    time.sleep(0.05)


def click():
    for down in (True, False):
        order(
            "input-send-event",
            events=[{"type": "btn", "data": {"button": "left", "down": down}}],
        )
        time.sleep(0.2)


def start(page, *args):
    words = " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)
    sh(f"cat > /page << 'END'\n{page}\nEND")
    sh(
        f"""rm -f /pid; setsid -c sh -c 'echo $$ > /pid; exec /window "$@" 3< /page 4<> /dev/fb0 \
      5< /dev/input/mice 6<> /place > /said' x {words} < /dev/tty9 2> /err & W=$!
      until grep -q '^23 ' /proc/$(cat /pid)/syscall; do sleep .1; done 2> /dev/null""",
        200,
    )


def ended():
    return sh('wait $W; echo "$? $(cat /said)"')


def far(a, b):
    return max(abs(x - y) for x, y in zip(a, b))


print(sh("insmod /mods/bochs.ko; sleep 2"))
print(
    sh(
        "uname -r; ls /dev/input; cat /sys/class/graphics/fb0/name /sys/class/graphics/fb0/virtual_size /sys/class/graphics/fb0/bits_per_pixel /sys/class/graphics/fb0/stride"
    )
)
sh(
    "chvt 9; printf '\\033[2J\\033[H\\n  This text has to be readable again.\\n' > /dev/tty9; printf '\\033[?25l' > /dev/tty9"
)
size, text = shot("text")
assert int(sh("cat /sys/class/graphics/fb0/bits_per_pixel")) == 32

W = window.W
page = "Welcome\nType your five words. A few letters of each are enough."
start(page, *W)
shown = shot("page")
want = window.Window(program, *W, size=size, page=page)
picture = want.picture()
want.close()
assert shown[0] == size
print("the real picture and the one of test.py differ by", far(shown[1], picture))
assert shown[1] == picture
print(
    sh(
        "cat /proc/$(cat /pid)/status | grep -E '^(Uid|Gid|Groups|CapEff|NoNewPrivs|Seccomp):'; ls /proc/$(cat /pid)/fd | tr '\\n' ' '"
    )
)
press(*"barl", "spc", *"overfu", "spc", *"unplu", "spc", *"dork", "spc", *"feeb", "ret")
said = ended()
assert said == "0 " + window.FIVE, said
print("typed with a real keyboard:", said)

start("Old\nText", *window.N)
for _ in range(60):
    move(-60, -60)
scale = min(size[0] / 1300, size[1] / 1080)
x, y = (
    int(size[i] // 2 + (at - mid) * scale) for i, (at, mid) in enumerate(((1200, 960), (740, 540)))
)
while x > 1 or y > 1:  # two steps of the mouse are three points
    a, b = min(20, x * 2 // 3), min(20, y * 2 // 3)
    move(a, b)
    x, y = x - a * 3 // 2, y - b * 3 // 2
    if not a and not b:
        break
shot("mouse")
click()
for _ in range(30):  # a busy laptop loses some steps of the mouse
    if sh("cat /said"):
        break
    move(5, 10)
    click()
else:
    sys.exit("the window takes no click")
said = ended()
assert said == "0 on", said
print("clicked with a real mouse:", said)

for sign, code in ((9, 137), (11, 139), (6, 134)):
    start(page, *W)
    sh(f"kill -{sign} $(cat /pid)")
    said = ended().split()[-1]  # the shell says "Killed" too
    assert said == str(code), said
    assert far(shot("crashed")[1], text) > 50  # the picture still stands there
    assert sh("/window end < /dev/tty9; echo $?") == "0"
    again = shot("again")
    assert again == (size, text), "the text is not back"
    assert " icanon" in sh("stty -a < /dev/tty9") and "-echo " not in sh("stty -a < /dev/tty9")
    print(
        f'ended by signal {sign}: the shell gets {said}, after "window end" the screen is as before'
    )

print(
    "no picture memory:",
    sh("/window none a:b < /dev/tty9 3< /page 4< /dev/null 5< /dev/null 6< /dev/null; echo $?"),
)
assert again == shot("after"), "a refusal touched the screen"
for n in range(3):
    print(
        "until the page stands:",
        sh(
            "sync; a=$(cut -d' ' -f1 /proc/uptime); /window show '' < /dev/tty9 3< /page 4<> /dev/fb0; echo $a $(cut -d' ' -f1 /proc/uptime)"
        ),
    )
sh("/window end < /dev/tty9")
# a second picture memory, like that of a second graphics card. It does not show our console
sh("insmod /mods/vfb.ko vfb_enable=1 videomemorysize=8000000 mode_option=1001x700-32")
said = sh(
    "/window show '' < /dev/tty9 3< /page 4<> /dev/fb1; echo $?; head -c 2000000 /dev/fb1 | tr -d '\\0' | wc -c"
)
print("second card", said.split())
assert said.split() == ["3", "0"], said
sh("/window end < /dev/tty9; rmmod vfb")
said = sh(
    f"{python}/bin/python3 -uI /window.py /window doors missing crash page 2>&1",
    3000,
)
print(said)
assert said.endswith("page: good")
print("ALL GOOD")
