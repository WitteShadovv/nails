# Two sessions the way a person has them, typed on the keyboard of the emulator.
import base64
import contextlib
import ctypes
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import time

memory = os.environ.get("MEMORY", "3072")  # MB, for a run with another laptop
PERSON, UID = "alice", 1000  # who types, another one in stories.py
if signed := os.path.exists(os.environ.get("DISKS", "") + "/secure"):  # see image.sh
    QEMU = re.sub(r"file=\S*\.fd(?= -drive)", f"file={SECURE[0]}", QEMU, count=1)
    # only the firmware itself writes its variables. For that it needs "smm", and a computer without it says so at once
    QEMU += " -machine smm=on -global driver=cfi.pflash01,property=secure,value=on"
m = create_machine(QEMU.replace("3072M", f"{memory}M"), name="laptop")
# the driver asks stty for the width, and the stty of Ubuntu also sets the terminal again with every question.
# That can undo what our program sets in the same moment, and then it waits for an Enter that nobody presses
m.get_tty_text = lambda tty: m.execute(
    f"fold -w $(od -An -tu1 -j1 -N1 /dev/vcsa{tty}) /dev/vcs{tty}"
)[1]
machines_qemu.append(m)  # so it also ends when the test fails
d = m.state_dir


def place(name, word):
    "the address of a made-up storage place with its login, as a company would show it"
    login = f"{name}:{word}"
    return f"https://{login}@{name}.repo.example"


FIRST = place("ab12cd34", "made-up-1")
SECOND = place("ef56gh78", "made-up-2")
LETTER = "Dear Mara, the violet teapot arrives on Thursday."
places = {}


def beside(*command, **more):
    "a program beside the emulator. Linux ends it with this test, however that ends"
    return subprocess.Popen(command, preexec_fn=lambda: ctypes.CDLL(None).prctl(1, 9), **more)


# ---- the pretended internet beside the emulator
def storage(number, *users):
    "a storage place, open for these users"
    if number in places:
        places[number].kill()
        places[number].wait()
    (d / f"users{number}").write_text(
        "".join(
            f"{u}:{{SHA}}{base64.b64encode(hashlib.sha1(p.encode()).digest()).decode()}\n"
            for u, p in users
        )
    )
    places[number] = beside(
        *[REST_SERVER, "--path", d / f"place{number}", "--htpasswd-file", d / f"users{number}"],
        *["--listen", f"127.0.0.1:443{number + 2}", "--tls"],
        *["--tls-cert", f"{CERTS}/cert.pem", "--tls-key", f"{CERTS}/key.pem"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def restic(number, *command):
    "the ordinary program with nothing but the key, to see what lies at a place"
    env = dict(os.environ, RESTIC_REPOSITORY=str(d / f"place{number}"), RESTIC_PASSWORD=KEY)
    return subprocess.run(
        [RESTIC, "--no-cache", "-q", *command], env=env, text=True, check=True, capture_output=True
    ).stdout


LINE = open(f"{FILES}/line").read().strip()
NAME = LINE.split("\n")[1][-24:]
# the account and the repository, as they stand in the first file
ACCOUNT = "/".join(
    re.search(r"githubusercontent\.com/(\S+)/b ", open(f"{FILES}/a").read())[1].split("/")[:2]
)
for f in "a", "b", "b2", "c", "t", "day1", "day3":
    shutil.copyfile(f"{FILES}/{f}", d / f)
    (d / f).chmod(0o600)


def publish(version, date):
    "another version. The second key is lost meanwhile, and the line stays the same"
    version, tools = f"VERSION={version} DATE={date}\n", io.BytesIO()
    with (
        tarfile.open(d / "c") as old,
        tarfile.open(fileobj=tools, mode="w:gz", format=tarfile.GNU_FORMAT) as new,
    ):
        for part in old:
            data = old.extractfile(part).read() if part.isreg() else b""
            if part.name.endswith("/version.sh"):
                data = version.encode()
            if TORNET and part.name.endswith("/torrc") and b"DirAuthority" not in data:
                data += open(
                    f"{TORNET}/client", "rb"
                ).read()  # it leads our Tor to the one of this test
            part.size = len(data)
            new.addfile(part, io.BytesIO(data))
    tools = tools.getvalue()
    program = open(f"{FILES}/program").read()
    program = re.sub(r"^VERSION=.*\n", version, program, flags=re.M)
    print_of = hashlib.sha256(tools).hexdigest()
    print_of = f"FINGERPRINT={print_of} SIZE={len(tools)}"
    program = re.sub("^FINGERPRINT=.*", print_of, program, flags=re.M)
    seals = b"".join(
        subprocess.run(
            [SSH_KEYGEN, "-Y", "sign", "-f", d / key, "-n", "second-start-2"],
            input=program.encode(),
            check=True,
            capture_output=True,
        ).stdout
        for key in ("day1", "day3")
    )
    (d / "b2").write_bytes(seals + program.encode())
    (d / "c").write_bytes(tools)


if TORNET:  # so that our Tor finds the one of this test
    publish(3, "2026-12-31")
(d / "name").write_text(NAME)
(d / "house.conf").write_text("""interface=CARD
driver=nl80211
ssid=Home
hw_mode=g
channel=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=green umbrella
""")
beside(PYTHON, "-I", INTERNET, str(d), CERTS)
storage(1, ("ab12cd34", "made-up-1"))
storage(2, ("ef56gh78", "made-up-2"))
shutil.copyfile(SECURE[1] if signed else f"{DISKS}/vars.fd", d / "vars.fd")
DISKS = os.environ.get("DISKS", DISKS)  # another Linux, see image.sh
for f in "disk", "two":  # what the laptop writes lies in small files of its own
    subprocess.run(
        [QEMU_IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2"]
        + ["-b", f"{DISKS}/{f}.qcow2", str(d / f"{f}.qcow2")],
        check=True,
    )
KEPT = ("disk.qcow2", "two.qcow2", "vars.fd")
seen = 0
SECRETS = []  # as bytes: half of the key of the normal disk, the five words, what opens the files


# ---- hands and eyes
def console(text, limit=900):
    "waits for a new line of Linux on the serial console"
    global seen
    end = time.time() + limit
    while time.time() < end:
        new = m.full_console_log[seen:]
        # the kernel writes its lines into the middle of those of systemd. Without them the pieces fit together again
        pieces = [re.sub(r"\[ *\d+\.\d+\] (?!systemd\[).*", "", x) for x in new]
        if re.search(text, "\n".join([*new, "".join(pieces)])):
            seen += len(new)
            return
        time.sleep(0.1)
    raise Exception(f"'{text}' did not come")


def typed(text, delay=0.05):
    """The keyboard of the emulator keeps only five letters while Linux is busy, the others get lost. So
    a line for the shell and an address have to stand there whole before Enter. All else goes as it is"""
    for _ in range(9):
        m.send_chars(text, delay)
        if not re.search("[;|&]|^rest:", text):
            break
        time.sleep(0.5)
        if "".join(text.split()) in "".join(m.get_tty_text("1").split()):
            break
        m.send_key("ctrl-u")
    m.send_chars("\n")


def connect():
    "the driver gives a slow computer five minutes to start, that is not always enough"
    for _ in range(4):
        try:
            return m.connect()
        except RuntimeError as why:  # when the emulator has ended, its number says how
            print("still starting:", why, m.process.poll())
    raise Exception("it does not start")


def screen(text, tty="1", limit=900):
    try:
        m.wait_until_tty_matches(tty, text, timeout=limit)
    except (
        Exception
    ):  # who waits for what? Without this only the picture is left of a program that hangs
        print(
            "WAITS:",
            m.execute("ps -eo pid,ppid,stat,wchan:24,tty,args | grep -v '\\]$' | tail -n 60")[1],
        )
        raise


def ours(text, limit=900):
    """Waits until our own screen says this and waits for an answer, and gives all that it says. The
    window (then "window" holds its answers) shows its page only as a picture. Linux knows the page"""
    global window
    look = """p=$(pgrep -nx window) && grep -q '^23 ' /proc/$p/syscall && {
      tr '\\0' '\\n' < /proc/$p/environ | sed 's/^PAGE=//' | grep -vE '^(PATH|PWD|WORDS)='
      grep -zq ^PAGE= /proc/$p/environ || cat /run/second/my/page
      echo '<ANSWERS>'; tr '\\0' '\\n' < /proc/$p/cmdline; }"""
    said, end = "", time.time() + limit
    while time.time() < end:
        code, said = m.execute(look)
        said, _, window = said.partition("<ANSWERS>\n")
        window = window.split("\n")[1:-1] if code == 0 else None
        if not window:
            said = m.get_tty_text("9").strip()
        # the page as text is all there when it ends with a question, but not at the line before the answers
        if re.search(text, said) and (window or re.search(r"(?<!one of these)[:?]$", said)):
            how = "the window" if window else "text"
            print(
                f"OUR SCREEN, {how}:", *filter(str.strip, said.split("\n")), window, sep="\n    | "
            )
            time.sleep(1)
            return said
        time.sleep(0.5)
    wifi = "nmcli -f NAME,DEVICE,STATE con; nmcli -f connection.permissions,802-1x con show eduroam; nmcli dev wifi"
    print("THE WI-FI:", m.execute(f"{wifi}; journalctl -b -u NetworkManager | tail -n 40")[1])
    raise Exception(f"'{text}' did not come on our screen, but {said}")


def picture():
    "Fedora leaves out the memory that our window draws into (/dev/fb0), so our screen is text there"
    return m.execute("test -c /dev/fb0")[0] == 0


def give(answer, delay=0.05):
    "an answer for our own screen. In the window the button that has it, Tab goes from one to the next"
    names = [x.split(":")[0].lstrip(".") for x in window or ()]
    if answer and answer in names:  # names[0] is the kind, and before the buttons come five words
        for _ in range(names.index(answer) + 5 * (names[0] == "words")):
            m.send_key("tab")
        answer = ""
    typed(answer, delay)


def click(x, y):
    "a real mouse from the corner to this point of the design, until the page is gone"
    page = m.succeed("pgrep -nx window").strip()
    wide, high = map(int, m.succeed("cat /sys/class/graphics/fb0/virtual_size").split(","))
    scale = min(wide / 1300, high / 1080)
    x, y = int(wide / 2 + (x - 960) * scale), int(high / 2 + (y - 540) * scale)
    for wait in range(1, 10):  # a slow laptop loses steps that come too fast
        for _ in range(25):
            m.send_monitor_command("mouse_move -60 -60")
            time.sleep(0.05 * wait)
        time.sleep(2)
        a, b = x * 1024 // wide, y * 576 // high  # so many steps of a mouse has every screen
        while a or b:
            m.send_monitor_command(f"mouse_move {min(20, a)} {min(20, b)}")
            a, b = a - min(20, a), b - min(20, b)
            time.sleep(0.05 * wait)
        m.screenshot("pointer")
        for button in 1, 0:
            time.sleep(1)
            m.send_monitor_command(f"mouse_button {button}")
        time.sleep(2)
        if m.execute(f"kill -0 {page}")[0]:
            return print("a real click was taken")
    raise Exception("the window takes no click")


def first_page():
    "NixOS starts the Wi-Fi again for each card. Who looks in that moment sees none and presses Enter"
    for _ in range(20):
        said = ours("Type your five words|sees no Wi-Fi yet")
        if "sees no" not in said:
            return said
        time.sleep(5)
        give("")
        time.sleep(5)
    raise Exception("no Wi-Fi on our screen")


def show(what, tty="1"):
    lines = [x.rstrip() for x in m.get_tty_text(tty).splitlines() if x.strip()]
    print(f"SCREEN, {what}:", *lines, sep="\n    | ")
    return "\n".join(lines)


def start():
    m.start()
    global seen
    seen = 0
    asks = "Cryptography Setup for (disk|home|swap)"
    # only when no disk has a question any more. NixOS asks for all three at once
    opened = r"Local Encrypted Volumes\.|Switch Root\.|Switching root"
    console(asks)
    for _ in range(5):  # the start picture asks without a word on the console, and it listens late
        time.sleep(5)
        typed(DISK_PASSWORD)
        with contextlib.suppress(Exception):
            console(opened, 60)
            break
    connect()
    m.wait_for_unit("multi-user.target", timeout=900)
    settled()
    of_disk = "$(cryptsetup status disk | awk '$1 == \"device:\" {print $2}')"
    dump = f"printf %s '{DISK_PASSWORD}' | cryptsetup luksDump -q --dump-volume-key --key-file - {of_disk}"
    SECRETS.append(bytes.fromhex("".join(m.succeed(dump).split("MK dump:")[1].split()))[:32])


def settled():
    "on a busy server Linux still finds devices, and restarts the Wi-Fi and the keyboard for them"
    m.succeed(
        "udevadm settle --timeout=900; systemctl start systemd-vconsole-setup || :", timeout=1000
    )


def prompt(who):
    screen(f"{who}@|keys in parentheses")
    if "keys in parentheses" in m.get_tty_text("1"):  # zsh asks somebody whose home is empty
        show("zsh has a question")
        m.send_chars("0")  # it writes an empty file of settings and never asks again
        screen(f"{who}@")


def login():
    for _ in range(5):  # after "exit" the old question still stands there, and letters get lost
        with contextlib.suppress(Exception):
            screen("login: ")
            time.sleep(1)
            typed(PERSON)
            screen("Password: ", limit=120)
            typed("normal")
            screen(f"{PERSON}@|keys in parentheses", limit=120)
            break
        m.succeed("systemctl restart getty@tty1")
    prompt(PERSON)


def private_wifi():
    "from now on only alice's own session knows the password of the Wi-Fi, as desktops like it"
    m.succeed("nmcli con modify Home connection.permissions user:alice wifi-sec.psk-flags 1")
    for _ in range(6):
        typed("clear; nmcli --ask connection up Home; echo rc=$?")
        screen(r"assword|rc=\d")
        if "assword" in m.get_tty_text("1"):
            time.sleep(1)
            typed("green umbrella")
            screen(r"rc=\d")
        if "rc=0" in m.get_tty_text("1"):
            return
        time.sleep(5)
    raise Exception("no Wi-Fi")


def power_off():
    # on a busy server Linux finds the power button late, and a press before that is lost
    button = "grep -l 'Power Button' /sys/class/input/event*/device/name | cut -d/ -f5"
    listens = f'ls -l /proc/$(pidof systemd-logind)/fd | grep -q "/$({button})$"'
    m.wait_until_succeeds(listens, timeout=900)
    m.send_monitor_command("system_powerdown")
    m.connected = False


def timers():
    mine = m.execute("su - alice -c 'XDG_RUNTIME_DIR=/run/user/1000 systemctl --user list-timers'")
    return m.succeed("systemctl list-timers --no-legend"), mine[1]


def quiet():
    "nothing in the second system fails again and again or keeps a processor busy for a whole minute"
    since, used = m.succeed("date +%s").strip(), []
    busy = "awk '/^cpu / {print $2 + $3 + $4 + $7 + $8}' /proc/stat"
    for _ in range(6):
        used.append(int(m.succeed(f"a=$({busy}); sleep 10; echo $(($({busy}) - a))")))
    log = f"journalctl -q -t systemd -o cat --since=@{since}"
    failed = m.succeed(f"{log} | grep 'Failed with result' | sort | uniq -c || :")
    print("QUIET, hundredths of a second in ten seconds each:", used, "failed:", failed.split("\n"))
    assert all(int(x.split()[0]) <= 3 for x in failed.splitlines()), failed
    assert min(used) < 500, m.succeed("ps aux --sort=-%cpu | head -20")


def sudo_asks():
    "the Debian laptop speaks German, and the last one is of Ubuntu"
    screen(f"password for {PERSON}|Passwort f.*{PERSON}|authenticate. Password")
    time.sleep(1)
    typed("normal")


def ready_and_click(session, private=False, line=LINE, places_gone=None):
    "the public line, and 'Power off'"
    places_gone = session == 2 if places_gone is None else places_gone
    login()
    if private:
        private_wifi()
    # a second Linux that waits for a crash, see image.sh. After each session the normal system has it again
    crash = "cat /sys/kernel/kexec_crash_loaded"
    off = m.execute("systemctl is-active kdump-tools")[0]
    assert m.succeed(crash) == ("0\n" if off else "1\n"), ("is kdump off?", off)
    typed("clear; sudo -i")
    sudo_asks()
    prompt("root")
    typed("sh")
    screen(r"sh-5|(?m:^# *$)")  # bash, or the dash of Debian
    typed("clear")
    *first, get, last = line.split("\n")
    for x in first:
        typed(x)
        time.sleep(1)
    for _ in range(5):  # like a person who sees that nothing came and types it once more
        typed(get, 0.05)
        if not m.execute(f"timeout 60 sh -c 'until test -s /run/{NAME}; do sleep 1; done'")[0]:
            break
        show("the first file does not come")
        m.send_key("ctrl-c")
        time.sleep(2)
    time.sleep(2)
    typed(last)
    screen("Ready[.]|Nothing was changed", limit=900)
    text = show("the public line")
    assert "Ready." in text
    assert m.succeed(crash) == "0\n"
    # the program that waits for the click has only our memory as its root. None when the Wi-Fi needs nothing from us
    wifi = m.execute("cat /proc/[0-9]*/root/wifi 2> /dev/null | wc -w")[1].strip()
    print("words that come along for the Wi-Fi:", wifi)
    group = "/sys/fs/cgroup/user.slice/user-*.slice"  # Fedora puts sudo into a session of its own
    m.succeed(f"cat {group}/session-*.scope/memory.swap.max | grep -x 0")
    assert ("Only 2 of 3 places had this program" in text) == places_gone, text
    left = m.succeed("ls -A /run").split()
    assert not [x for x in left if x == NAME or x.startswith("y.")], left
    power_off()
    closed(session)


def closed(session):
    "both disks are copied in the moment they are closed"
    console("second-start: the disks are closed")
    m.send_monitor_command("stop")
    for f in KEPT:
        shutil.copy(d / f, d / f"closed{session}-{f}")
    m.send_monitor_command("cont")
    connect()
    settled()


def refused():
    "with full rights: nothing writes to the disks and nothing switches swap on"
    disks = ["vda", "vda2", "nvme0n1", "nvme0n1p2", "mapper/disk", "mapper/home"]
    disks += ["vda3", "mapper/laptop--vg-root"] if signed else []
    tries = [f"dd if=/dev/zero of=/dev/{x} bs=512 count=1 oflag=direct conv=nocreat" for x in disks]
    tries += [
        "swapon /dev/nvme0n1p1",
        "swapoff /dev/zram0",
        "echo 1 > /sys/block/zram0/reset",
        "blockdev --setrw /dev/nvme0n1",
        "blockdev --setrw /dev/vda2",
        "echo 0 100 linear /dev/nvme0n1 2000000 | dmsetup create more",
        f"echo -n '{DISK_PASSWORD}' | cryptsetup open --key-file - /dev/nvme0n1p2 more",
        "mount -o remount,rw /run/second/low",
        "partx -a /dev/nvme0n1",
        "mount /dev/vda1 /mnt",
        "dd if=/dev/zero of=/root/s bs=1M count=16; mkswap /root/s; swapon /root/s",
        "fallocate -l 16M /home/s; mkswap /home/s; swapon $(losetup -f --show /home/s)",
        "grep 0 /proc/sys/kernel/kexec_load_disabled",
        "cd /proc/sys/kernel/usermodehelper; echo 4294967295 511 > bset; grep 4294967295 bset",
        # kdump rests, its memory belongs to the session, and a small fault of Linux stays a small one
        "systemctl is-active kdump-tools kdump",
        "grep [1-9] /sys/kernel/kexec_crash_size /proc/sys/kernel/panic_on_oops",
    ]
    for command in tries:
        code, text = m.execute(f"({command}) 2>&1")
        print(f"REFUSED? {command} -> {code} {text.strip()[-100:]!r}")
        assert code != 0, command
    m.succeed("rm -f /root/s; losetup -D; rm -f /home/s")
    # the only swap lies in memory, pressed together, and nobody can switch it off to lay it elsewhere
    print(
        "SWAP:",
        m.succeed(
            "cat /proc/swaps /sys/block/zram0/mm_stat; free -m; grep -w cma /proc/zoneinfo || :"
        ).split("\n"),
    )
    assert m.succeed("awk 'NR > 1 {print $1}' /proc/swaps").split() == ["/dev/zram0"]
    assert m.succeed("cat /sys/module/zswap/parameters/enabled") == "N\n", (
        "a second swap in front of it"
    )
    # the programs of the very last step would keep it alive to the end, with old pieces of the session in it
    assert "noswap" in m.succeed("findmnt -no OPTIONS /run/initramfs")
    print("disks left in Linux:", m.succeed("lsblk -rno NAME,RO,MOUNTPOINTS").split("\n"))
    # the desktop offers none of them, see power-off.sh
    hidden = "udevadm info -q property /sys/class/block/$d | grep -qx UDISKS_IGNORE=1"
    offered = m.succeed(
        f"cd /dev; for d in [dnv]*; do [ ! -b $d ] || {hidden} || echo $d; done"
    ).split()
    assert not offered, ("a click on these gives an error", offered)


def linux_helps():
    """a program that falls over is written down, and Linux still loads its own parts when needed. Gives
    the files with the memory of that program. Hidden texts can stand in there"""
    kept = "find /var/lib/systemd/coredump /var/crash -type f 2> /dev/null || :"
    before = m.succeed(kept)
    falls = "sleep 999 & echo $!; sleep 1; kill -SEGV $!; wait $!"
    code, number = m.execute(f"su - alice -c '{falls}' 2> /dev/null")
    assert code == 139, (code, number)
    written = f"coredumpctl info --no-pager {number.strip()}"
    m.wait_until_succeeds(f"{written} | grep 'Signal: 11'", timeout=300)
    print("the crash in the log:", m.succeed(written).split("\n"))
    m.execute("rmmod udf || :; mount -t udf none /tmp")  # there is no such disk, but Linux looks
    m.succeed("lsmod | grep '^udf'")
    return m.succeed(kept).replace(before, "").strip()


def services():
    "a sync or a backup of the normal system runs here too, but it sees the normal home, only to read"
    failed = m.succeed("systemctl --failed --plain --no-legend | grep -v wait-online || :")
    assert not failed.strip(), failed
    look = "cat /home/alice/letter.txt; ls -A /home/alice; ! touch /home/alice/x"
    assert LETTER in m.succeed("su alice -c 'cat ~/letter.txt; touch ~/x; rm ~/x'")
    # through a file, because SELinux lets no service write into the pipe of this test
    run = 'systemd-run -q --wait -E PATH="$PATH" -p StandardOutput=truncate:/run/said'
    for who in "User=alice", "User=root", "DynamicUser=yes":
        code, text = m.execute(
            f"{run} -p {who} sh -c '{look}' 2>&1 || code=$?; cat /run/said; exit ${{code:-0}}"
        )
        print(f"A SERVICE, {who} -> {code} {text!r}")
        assert code == 0 and "teapot" not in text and "dotfiles" not in text, text
        assert ("a normal letter" in text) == ("alice" in who or "root" in who), text
    drop = "/run/systemd/system/plain.service.d/second-start.conf"
    m.succeed(f"install -D -m 644 /dev/null {drop}; systemctl daemon-reload")
    text = m.succeed(f"{run} --unit plain -p User=alice cat /home/alice/letter.txt; cat /run/said")
    assert LETTER in text, (
        "without our file a service sees the hidden letter, else this test is blind"
    )
    desktop = m.succeed("systemctl show display-manager -P BindReadOnlyPaths -P DropInPaths")
    assert "/home" not in desktop, ("the login of the desktop has to see the hidden home", desktop)
    # the log and the one of Linux itself have names of hidden files, and some services send them to another computer
    for log in (
        "journalctl -q -n 3 -o cat",
        "head -n 1 /dev/kmsg",
    ):  # SELinux lets "dmesg" write into no file of ours
        look = f"sh -c '{log} 2> /dev/null || :'; cat /run/said"
        seen = [m.succeed(f"{run} {unit} {look}").strip() for unit in ("", "--unit plain")]
        assert not seen[0] and seen[1], (
            "a service reads the log, or this test is blind",
            log,
            seen,
        )
    hears = "systemd-analyze cat-config systemd/journald.conf | grep ^ForwardToSyslog | tail -n 1"
    assert m.succeed(hears) == "ForwardToSyslog=no\n", (
        "syslog of Debian gets each line, when its file comes after ours"
    )
    closes = [
        m.succeed(f"systemctl show {s} -P ProtectKernelLogs").strip()
        for s in ("plain", "nix-daemon", "NetworkManager")
    ]
    assert closes == ["no", "no", "yes"], ("Nix builds without its walls then", closes)
    assert (
        "active" not in m.execute("systemctl is-active cron crond cronie rsyslog auditd")[1].split()
    ), "they should rest"
    kinds = "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate"
    units = " ".join(f"{x}.target systemd-{x}.service" for x in kinds)
    assert m.succeed(f"systemctl show -P LoadState {units}").split() == ["masked"] * 8, "no sleep"
    login1 = "org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager"
    assert m.succeed(f"busctl call {login1} CanSuspend") == 's "no"\n', "no desktop may offer it"
    m.fail("systemctl start systemd-suspend")


def in_order():
    "our screen came after the net and its groups, and before every login"

    def when(unit, what):
        return int(m.succeed(f"systemctl show {unit} -P {what}TimestampMonotonic"))

    begun, done = when("second-start", "ExecMainStart"), when("second-start", "ActiveEnter")
    for unit in "NetworkManager", "user.slice", "machine.slice":
        assert 0 < when(unit, "ActiveEnter") < begun, (unit, begun)
    for unit in (
        "systemd-user-sessions",
        "display-manager",
    ):  # NixOS has no desktop here, then it is 0
        late = when(unit, "InactiveExit")
        assert begun < done < late or "manager" in unit and not late, (unit, begun, done, late)


def rebuilt():
    "nixos-rebuild test with another plan of the disks. Linux must not wait for disks that are closed"
    new = "cat /etc/fstab; echo /dev/disk/by-label/ESP /boot vfat defaults 0 2; "
    new += "echo /dev/mapper/swap none swap defaults 0 0; "
    new += "echo /dev/mapper/home /home ext4 defaults 0 2"
    m.succeed(f"({new}) > /etc/new; mv /etc/new /etc/fstab; systemctl daemon-reload")
    print(m.succeed("timeout 60 systemctl start local-fs.target swap.target; systemctl list-jobs"))
    assert m.succeed("findmnt -no FSTYPE /home").strip() == "tmpfs"


def fill():
    "/ and the hidden home take no more, and a save goes through all the same"
    m.succeed("install -d -o alice /home/alice/.cache")
    # with real programs, because Linux has a short way for zeros. What is packed already can't be pressed together
    packed = " ".join(f"--exclude=*.{x}" for x in ("zst", "xz", "gz", "snap"))
    much = f"while tar -c {packed} $(ls -d /nix /usr 2> /dev/null) 2> /dev/null; do :; done"
    for place in ["/home/alice/.cache", "/"]:
        m.execute(f"{much} | dd of={place}/fill bs=1M iflag=fullblock", timeout=1800)
    print(m.succeed("df -BM / /home; free -m"))
    free = [int(x) for x in m.succeed("stat -f -c %a / /home").split()]
    assert max(free) < 1000, ("pieces of 4 KB that are still free", free)
    # and a program takes 400 MB more than there is. It goes on, because what lies still is pressed together
    more = int(m.succeed("awk '/^MemAvailable/ {print int($2 / 1024) + 400}' /proc/meminfo"))
    full = "dd bs=1 count=1 status=none | wc -c; free -m >&2; cat /sys/block/zram0/mm_stat; wc -c"
    # Linux ends the biggest program when it can't keep what was used in the last second, see power-off.sh. On a slow
    # computer that can hit this one, so it may try once more
    takes = f"({much}) | head -c {more}M | tail -c {more}M | ({full})"
    code, took = m.execute(takes, timeout=1800)
    if code == 137:
        print("SWAP: too slow, so Linux ended the program. Once more")
        took = m.succeed(takes, timeout=1800)
    took = took.split()
    print(f"SWAP: a program took {more} MB more. The compressed memory held", end=" ")
    print(f"{int(took[1]) >> 20} MB in {int(took[3]) >> 20} MB", took)
    assert int(took[-1]) == more * 2**20 - 1, took
    saves = os.listdir(d / "place1" / "snapshots")
    said = m.succeed(
        "su -s /bin/sh alice -c 'cd; /run/second/busybox sh /run/second/save.sh once' 2>&1",
        timeout=900,
    )
    print("the save with full memory says:", said)
    assert set(os.listdir(d / "place1" / "snapshots")) - set(saves), said


def end_of(session, meanwhile=lambda: None, restart=False, switch=power_off):
    """power off or restart in the hidden session. Then both disks have to be the same as when they were
    closed. The emulator ends at a restart too"""
    if restart:  # somebody from Windows holds the keys, and Linux counts a held key many times
        m.send_monitor_command("sendkey ctrl-alt-delete 3000")
        m.connected = False
    else:
        switch()
    meanwhile()
    for i in range(300):
        if m.process.poll() is not None:
            break
        try:
            m.send_key("ret")  # the last screen waits for it when it has something to say
            m.screenshot(f"end{session}-{i:02}")
        except Exception:  # it went off in this moment
            break
        time.sleep(2)
    m.wait_for_shutdown()
    restarted = [
        x for x in m.full_console_log if re.search("Restarting system|sysrq: Resetting", x)
    ]
    assert bool(restarted) == restart, "the other end"
    unchanged(session)
    emptied()


def unchanged(session):
    for f in KEPT[:2]:
        pair = [str(d / f"closed{session}-{f}"), str(d / f)]
        subprocess.run([QEMU_IMG, "compare", *pair], check=True)
    assert (d / f"closed{session}-vars.fd").read_bytes() == (d / "vars.fd").read_bytes()
    print(f"RESULT session {session}: both whole disks and the firmware are unchanged")


def emptied():
    "the memory of the emulator is a file, and it is still there when the laptop is off"
    # the last but the secrets is how kdump starts its Linux. It lay in the memory that nobody else gets
    texts = b"a piece of the film", b"Dear Mara", b"made-up-1", b"reset_devices systemd.unit="
    left = dict.fromkeys([*texts, *SECRETS], 0)
    with open(d / "ram", "rb") as ram:
        while piece := ram.read(2**24):
            for text in left:
                left[text] += piece.count(text)
                if text in SECRETS and text in piece:  # what lies beside it tells where it was
                    at = piece.index(text)
                    page = re.sub(rb"\0{9,}", b" ... ", piece[at & ~4095 : (at & ~4095) + 4096])
                    print("FOUND:", hex(ram.tell() - len(piece) + at), "in the page", page)
    print("RESULT left in the memory:", left)
    if any(
        left[x] for x in SECRETS
    ):  # only the whole memory tells who held that page. All in it is made up
        with open(d / "ram", "rb") as ram, gzip.open(m.out_dir / "memory.gz", "wb", 1) as kept:
            shutil.copyfileobj(ram, kept, 2**24)
    assert not any("the memory is not emptied" in x for x in m.full_console_log), (
        "it came to no end"
    )
    # then it would restart, and the emulator ends in the same way
    assert not any("Kernel panic" in x for x in m.full_console_log), (
        "Linux gave up in the last step"
    )
    # each round writes until Linux ends it. One that could not begin would be quiet
    rounds = sum("Killed process" in x and "(dd)" in x for x in m.full_console_log)
    assert rounds >= 4, f"only {rounds} rounds of the last step wrote until nothing was left"
    assert not any('comm="fallocate"' in x for x in m.full_console_log), (
        "SELinux keeps it from the fast way"
    )
    # the swap in the memory (zram) has forgotten everything, see lock.rs. Linux writes this when nothing is left for
    # dd. The one of Debian 13 does not tell it
    _, told, last = "\n".join(m.full_console_log).rpartition("Mem-Info:")
    kept = sum(map(int, re.findall(r"zspages:(\d+)kB", last)))
    assert told and not kept, f"the swap still has {kept} kB"
    # one of the 10000 pieces of 4 KB that the film has may stay, each has 205 of these lines
    film, *secrets = left.values()
    assert film < 300 and sum(secrets) < 3 and not any(left[x] for x in SECRETS), left


def online():
    # not a name of ours, because those are looked for on the disks afterwards
    m.wait_until_succeeds("curl -skI https://nowhere.example/ -o /dev/null", timeout=900)


# ---- the sessions
publish(2, "2026-12-01")  # so that there is an older one with a number for the second session
with subtest("an ordinary day before"):
    start()
    login()
    typed("clear; echo a normal letter > letter.txt")
    # the house and the shell of this test are no part of the laptop: no units/services.conf for them
    for x in "house", "backdoor":
        drop = f"/etc/systemd/system.control/{x}.service.d/second-start.conf"
        # when memory is full Linux ends one program, and without this systemd would end the whole shell of this test
        m.succeed(
            f"install -D -m 644 /dev/null {drop}; printf '[Service]\\nOOMPolicy=continue\\n' > {drop}"
        )
    m.wait_until_succeeds("nmcli dev wifi connect Home password 'green umbrella'", timeout=900)
    online()
    m.succeed("timedatectl set-timezone Europe/Berlin")
    assert "systemd-tmpfiles-clean" in timers()[0], "the normal system has its timers"
    assert linux_helps(), (
        "the normal system keeps the memory of a program, else the next look is blind"
    )

with subtest("the first session: new"):
    typed("exit")
    ready_and_click(1)
    assert "Program: version 2 of " in first_page()
    assert bool(window) == picture(), "it is only text"
    m.screenshot("our-screen")
    # the start picture of Ubuntu lay over our page at times, and it can read the keys
    m.fail("pgrep -x plymouthd")
    m.send_monitor_command(f"screendump {d}/seen")
    assert max((d / "seen").read_bytes()[-3:]) > 40, "the corner is black, nobody sees our page"
    give("new")
    m.wait_for_unit("multi-user.target", timeout=900)
    assert "overlay" in m.succeed("findmnt -no FSTYPE /")
    login()
    online()
    m.succeed("systemctl is-active second-start-save second-start-last")
    print("timers in the hidden session:", timers())
    assert not timers()[0].strip() and "0 timers" in timers()[1], timers()
    quiet()
    # what a desktop starts at the login. Here a program with the name of a terminal stands for it
    m.succeed(
        "mkdir -p /tmp/t; printf '#!/bin/sh\\nshift; exec \"$@\"' > /tmp/t/xterm; chmod 755 /tmp/t/xterm"
    )
    opens_it = m.succeed("sed -n s/^Exec=//p /etc/xdg/autostart/second-start.desktop").strip()
    typed(f"clear; PATH=/tmp/t:$PATH {opens_it}")
    screen("Enter takes these five")
    words = re.search(r"\n +([a-z]+(?:-[a-z]+){4})\s*\n", m.get_tty_text("1"))[1]
    typed("")
    screen("Your five words:")
    SECRETS.append(words.encode())
    time.sleep(1)
    typed("tulip-zzz")
    screen("Not in the list: zzz")
    time.sleep(1)
    typed(words)
    screen("The address:")
    time.sleep(1)
    typed("www.repo.example")
    screen(">> This is not the address")
    time.sleep(1)
    typed(f"rest:{FIRST}/")
    screen("Done[.]|Not saved yet")
    assert "Done." in show("the end of the setup")
    typed("clear; sh /run/setup second")
    screen("The second address")
    time.sleep(1)
    typed(f"rest:{SECOND}")
    screen("both companies|Not saved yet")
    assert "both companies" in show("the second place")
    KEY = re.search(r"key='([^']+)'", m.succeed("cat /run/second/my/key"))[1]
    SECRETS.append(KEY.encode())
    links = [json.loads((d / f"{k}.json").read_text()) for k in ("start", "nailsrun")]
    assert [*links[0].values()] == [*links[1].values()] and len(links[0]) == 2, links
    assert not links[0].keys() & links[1].keys(), "each service knows another name"

    typed(f"clear; echo '{LETTER}' > letter.txt; mkdir dotfiles setup; ln -s dotfiles .config")
    film = m.succeed(
        "cd /home/alice; (yes 'a piece of the film' || :) | head -c 40000000 > 'a film'; sha256sum 'a film'"
    )
    m.succeed("chown alice '/home/alice/a film'")
    m.succeed("echo planted | tee /etc/planted /var/lib/planted /planted; sync")
    if (
        "DISKS" not in os.environ
    ):  # the normal NixOS has a folder of its own there, and a save would leave it out
        m.fail("mountpoint /home/alice/Work")
    before = os.listdir(d / "place1" / "snapshots")
    refused()
    assert not linux_helps()
    services()
    in_order()
    rebuilt()
    for _ in range(100):  # the save every five minutes comes by itself
        if set(os.listdir(d / "place1" / "snapshots")) - set(before):
            break
        time.sleep(5)
    else:
        raise Exception("no save came by itself")
    print("a save came by itself")
    time.sleep(10)
    # the last save once by hand, to see that it makes room first and that all services go on
    m.succeed("echo x | tee /tmp/left /var/tmp/left")
    m.succeed(
        "install -o alice -m 600 /dev/null /run/alive"
    )  # not in /dev/shm, that is emptied at a logout
    typed("(trap '' TERM HUP; while :; do date +%s >> /run/alive; sleep 1; done) &")
    m.wait_until_succeeds("test -s /run/alive", timeout=30)
    begun = int(m.succeed("date +%s"))
    m.succeed("/run/second/busybox sh /run/second/save-as-person.sh last", timeout=900)
    lived = int(m.succeed("tail -n 1 /run/alive; rm /run/alive")) - begun
    print(f"a program that does not want to end lived {lived} s longer")
    assert 20 < lived < 60
    m.screenshot("saved")
    m.succeed("/run/second/window end < /dev/tty9; chvt 1")
    assert not m.succeed("ls -A /tmp /var/tmp | grep left || :"), "it still takes memory"
    print("left in /tmp and /var/tmp:", m.succeed("ls -A /tmp /var/tmp").split("\n"))
    online()
    m.succeed("systemctl start getty@tty1")  # it ended the login too, as at a real power-off
    login()
    typed("clear; echo 'And bring the green umbrella.' >> letter.txt")
    time.sleep(1)
    fill()
    end_of(1)
    for n in 1, 2:
        files = restic(n, "ls", "latest")
        assert "green umbrella" in restic(n, "dump", "latest", "/letter.txt")
        assert "/Normal files/" not in files, files
    saved = restic(1, "dump", "latest", "/.saved").split("\n")
    clock = time.strftime("%H:%M", time.gmtime(int(saved[1]) + 3600))
    assert saved[0].endswith(clock), ("not the clock of Berlin", saved, clock)

with subtest("between them: the first company closes the account"):
    storage(1)
    for host in "nails", "raw":
        (d / f"{host}.down").touch()
    publish(1, "2026-01-02")  # somebody sends an old version, and all of GitHub is gone

with subtest("the second session: only the desktop knows the password of the Wi-Fi"):
    start()
    online()
    m.fail("ls /planted /etc/planted /var/lib/planted")
    # with HISTFILE= mistyped, so only our program keeps the lines away from the disk
    line = LINE.replace("nails.run", "start.nails.run").replace("HISTFILE", "HISTFLE")
    ready_and_click(2, private=True, line=line)
    ours("None of the Wi-Fi here lets this laptop in")  # nobody here keeps the password open
    give("1")
    ours("For .Home")
    m.screenshot("password")
    give("green umbrela")
    ours("not right")
    assert bool(window) == picture(), "it is only text"
    m.execute("pkill -9 -x window")  # it breaks. The same page comes as text, and all goes on
    ours("not right")
    assert not window
    give("green umbrella")
    assert "this program is old" in first_page()
    give("tulip-zzz")
    ours("Not in the list: zzz")
    give(words.upper(), 0.05)
    screen(
        "Right words|open nothing|Which one", tty="9"
    )  # a fast laptop shows the first of them very shortly
    text = show("while the files come", tty="9")
    assert "open nothing" not in text and "Your five words" not in text, (
        "the words still stand there"
    )
    assert "You had one of 2026-12-01 before" in " ".join(ours("Which one").split())
    give("on")
    text = ours("You last saved on")
    assert saved[0] in text, (saved, text)
    # the first company is gone, so newer files could lie there. Enter alone does not go on
    assert "If you go on with old files" in " ".join(text.split()), text
    give("")
    time.sleep(5)
    ours("Which one")
    m.fail("systemctl is-active multi-user.target")
    give("on")
    m.wait_for_unit("multi-user.target", timeout=900)
    login()
    typed("clear; cat letter.txt; ls -A")
    screen("Dear Mara.*\n.*green umbrella")
    show("the letter in the second session")
    # the film shows its name and lies at the storage company until somebody opens it
    room = "df -BM /home | awk 'END {print $3 + 0}'"
    why = m.succeed("cat /run/second/my/shown; df -BM /home; findmnt; dmesg | tail")
    assert int(m.succeed(room)) < 10, why
    print("the home:", m.succeed("findmnt -no FSTYPE,OPTIONS /home/alice"))
    m.fail("dmesg | grep 'inode number too big'")  # after that stands the name of a hidden file
    print(m.succeed("systemctl show home-alice.mount -p Before; pgrep -af 'restic -q mount'"))
    # so the home stays until the last save is done, because every service comes after local-fs.target
    assert "local-fs.target" in m.succeed("systemctl show home-alice.mount -P Before").split()
    assert m.succeed("cd /home/alice; sha256sum 'a film'") == film
    assert int(m.succeed(room)) < 10
    # Linux ends one of our programs because memory is full. The laptop stays on, the film opens
    unit = "/sys/fs/cgroup/second.slice/second-start.service"
    # the emulated NixOS stops at full memory, an ordinary one ends a program
    m.succeed(f"echo 0 > /proc/sys/vm/panic_on_oom; echo 300M > {unit}/memory.max")
    m.succeed(f"echo 0 > {unit}/memory.swap.max")  # it would fill the swap first, for ten minutes
    m.execute(f"sh -c 'echo $$ > {unit}/cgroup.procs; exec /run/second/busybox tail /dev/zero'")
    assert m.succeed(f"grep '^oom_kill ' {unit}/memory.events").split()[1] != "0"
    time.sleep(30)
    m.succeed(f"echo max | tee {unit}/memory.max {unit}/memory.swap.max")
    m.succeed("systemctl is-active second-start.service")
    m.succeed("echo 3 > /proc/sys/vm/drop_caches")
    assert m.succeed("cd /home/alice; sha256sum 'a film'") == film
    m.fail("ls /planted")
    m.fail("ls /etc/planted")
    m.fail("ls /var/lib/planted")
    alice = "su - alice -c "
    assert m.succeed(alice + "'cat \"Normal files/letter.txt\"'") == "a normal letter\n"
    m.fail(alice + "'echo more >> \"Normal files/letter.txt\"'")
    assert m.succeed("readlink /home/alice/.config").strip() == "dotfiles"
    refused()
    # what the program has to say during the session is told once an hour
    m.succeed("rm -f /run/second/my/count")
    m.execute("/run/second/busybox sh /run/second/save-as-person.sh once")
    screen("only in one of your two places. Your first storage place")
    # the film gets a new name, and the program that shows it ends
    m.succeed("su - alice -c 'mv \"a film\" \"the film\"'; pkill -9 -f '[r]estic -q mount'")
    m.fail("cat '/home/alice/the film' > /dev/null")
    m.execute("/run/second/busybox sh /run/second/save-as-person.sh once")
    screen("do not open any more in this session")
    typed("clear; echo 'written in the second session' >> letter.txt")
    # No place answers at the end, for longer than systemd waits. Here that is one minute, not 30
    limit = "/run/systemd/system/poweroff.target.d/overrides.conf"
    m.succeed(f"printf '[Unit]\\nJobTimeoutSec=60s\\n' > {limit}; systemctl daemon-reload")
    limits = m.succeed("systemctl show poweroff.target reboot.target halt.target -p JobTimeoutUSec")
    assert limits.count("infinity") == 3, limits
    places[2].kill()

    def nobody_answers():
        time.sleep(150)
        assert m.process.poll() is None, "it went off without the last save"
        m.screenshot("not-saved-yet")
        storage(2, ("ef56gh78", "made-up-2"))

    end_of(2, nobody_answers)
    assert "second session" in restic(2, "dump", "latest", "/letter.txt")
    assert "/a film" not in restic(2, "ls", "latest")
    env = dict(os.environ, RESTIC_REPOSITORY=str(d / "place2"), RESTIC_PASSWORD=KEY)
    dump = [RESTIC, "--no-cache", "-q", "dump", "latest", "/the film"]
    dump = subprocess.run(dump, env=env, check=True, capture_output=True).stdout
    assert hashlib.sha256(dump).hexdigest() == film.split()[0], len(dump)

with subtest("an ordinary day afterwards"):
    start()
    # the start picture of the normal system crashes on a very slow emulator now and then
    failed = m.succeed(
        "systemctl --failed --plain --no-legend | grep -vE 'wait-online|plymouth-start' || :"
    )
    assert not failed.strip(), failed
    bad_end = "journalctl -b -q --no-pager | grep -iE 'recover|unclean|corrupt|not properly|dirty'"
    print("words about a bad end in the log:", m.execute(bad_end)[1].strip() or "none")
    traffic = m.execute("journalctl -q --no-pager -g 'incoming IP traffic'")[1]
    print("traffic in the log:", traffic.split("\n"))
    assert not re.search(r"\d(\.\d+)?M incoming", traffic), (
        "the log tells of each session by its traffic"
    )
    kdump = m.execute("journalctl -q --no-pager -o cat -g 'kdump|kexec'")[1]
    print("kdump in the log:", kdump.split("\n"))
    assert not re.search("unload|Lockdown", kdump), "the log tells that it was taken away"
    m.succeed("grep -q 'normal letter' /home/alice/letter.txt")
    print("history:", m.execute("cat /root/.bash_history /home/alice/.bash_history")[1].split("\n"))
    # the raw opened disks, deleted files and free room too
    marks = [KEY, words, words.replace("-", " "), words.upper(), "made-up-1", "ab12cd34"]
    marks += [
        "Dear Mara",
        LINE.split("\n")[-1],
        NAME,
        "HISTFLE",
        "Type your five words",
        "nails.run",
    ]
    marks += [ACCOUNT, "nailsrun.uber.space"]
    search = " ".join(f"-e '{x}'" for x in [*marks, "a normal letter"])
    found = m.succeed(
        "sync; cat $(lsblk -rnpo NAME,TYPE | awk '/ crypt$/ {print $1}' | sort -u) | tr -s '\\000' '\\n' |"
        f" grep -aoF {search} | sort | uniq -c",
        timeout=3000,
    )
    print("found on the opened disks:", found)
    assert "a normal letter" in found, "the search itself does not work"
    assert not any(x in found for x in marks), found
    m.shutdown()
print(f"RESULT two whole sessions passed, with {memory} MB of memory")
