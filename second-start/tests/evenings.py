# Two evenings the way a person has them, typed on the keyboard of the emulator.
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import time

m = create_machine(QEMU, name="laptop")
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
    places[number] = subprocess.Popen(
        [REST_SERVER, "--path", d / f"place{number}", "--htpasswd-file", d / f"users{number}"]
        + ["--listen", f"127.0.0.1:443{number + 2}", "--tls"]
        + ["--tls-cert", f"{CERTS}/cert.pem", "--tls-key", f"{CERTS}/key.pem"],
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
NUMBER = LINE.split("\n")[2][-20:]
for f in "a", "b", "c", "key1", "key3":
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
            [SSH_KEYGEN, "-Y", "sign", "-f", d / key, "-n", "second-start"],
            input=program.encode(),
            check=True,
            capture_output=True,
        ).stdout
        for key in ("key1", "key3")
    )
    (d / "b").write_bytes(seals + program.encode())
    (d / "c").write_bytes(tools)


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
subprocess.Popen([PYTHON, "-I", INTERNET, str(d), CERTS])
storage(1, ("ab12cd34", "made-up-1"))
storage(2, ("ef56gh78", "made-up-2"))
for f in "disk", "two":  # what the laptop writes lies in small files of its own
    subprocess.run(
        [QEMU_IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2"]
        + ["-b", f"{DISKS}/{f}.qcow2", str(d / f"{f}.qcow2")],
        check=True,
    )
shutil.copyfile(f"{DISKS}/vars.fd", d / "vars.fd")
KEPT = ("disk.qcow2", "two.qcow2", "vars.fd")
seen = 0


# ---- hands and eyes
def console(text, limit=900):
    "waits for a new line of Linux on the serial console"
    global seen
    end = time.time() + limit
    while time.time() < end:
        for i in range(seen, len(m.full_console_log)):
            if text in m.full_console_log[i]:
                seen = i + 1
                return
        time.sleep(0.1)
    raise Exception(f"'{text}' did not come")


def typed(text, delay=0.02):
    m.send_chars(text + "\n", delay)


def connect():
    "the driver gives a slow computer five minutes to start, that is not always enough"
    for _ in range(4):
        try:
            return m.connect()
        except RuntimeError:
            print("still starting")
    raise Exception("it does not start")


def screen(text, tty="1", limit=900):
    m.wait_until_tty_matches(tty, text, timeout=limit)


def show(what, tty="1"):
    lines = [x.rstrip() for x in m.get_tty_text(tty).splitlines() if x.strip()]
    print(f"SCREEN, {what}:", *lines, sep="\n    | ")
    return "\n".join(lines)


def start():
    m.start()
    global seen
    seen = 0
    console("enter passphrase for disk")
    time.sleep(1)
    typed(DISK_PASSWORD)
    connect()
    m.wait_for_unit("multi-user.target", timeout=900)


def login():
    screen("login: ")
    typed("alice")
    screen("Password: ")
    typed("normal")
    screen("alice@")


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
    m.send_monitor_command("system_powerdown")
    m.connected = False


def timers():
    mine = m.execute("su - alice -c 'XDG_RUNTIME_DIR=/run/user/1000 systemctl --user list-timers'")
    return m.succeed("systemctl list-timers --no-legend"), mine[1]


def ready_and_click(evening, private=False, line=LINE):
    "the public line, 'Power off', and both disks are copied in the moment they are closed"
    login()
    if private:
        private_wifi()
    typed("clear; sudo bash")
    screen("password for alice")
    time.sleep(1)
    typed("normal")
    screen("root@laptop")
    typed("clear")
    *first, last = line.split("\n")
    for x in first:
        typed(x)
        time.sleep(1)
    m.wait_until_succeeds(f"test -s /run/{NUMBER}", timeout=300)
    time.sleep(2)
    typed(last)
    screen("Ready[.]|Nothing was changed", limit=900)
    text = show("the public line")
    assert "Ready." in text and ("Only your desktop knows" in text) == private
    left = m.succeed("ls -A /run").split()
    assert not {"a", "b", "k", "s", "t", NUMBER} & set(left), left
    power_off()
    console("second-start: the disks are closed")
    m.send_monitor_command("stop")
    for f in KEPT:
        shutil.copy(d / f, d / f"closed{evening}-{f}")
    m.send_monitor_command("cont")
    connect()


def refused():
    "with full rights: nothing writes to the disks and nothing switches swap on"
    disks = "vda", "vda2", "nvme0n1", "nvme0n1p2", "mapper/disk", "mapper/home"
    tries = [f"dd if=/dev/zero of=/dev/{x} bs=512 count=1 oflag=direct conv=nocreat" for x in disks]
    tries += [
        "swapon /dev/nvme0n1p1",
        "blockdev --setrw /dev/nvme0n1",
        "blockdev --setrw /dev/vda2",
        "echo 0 100 linear /dev/nvme0n1 2000000 | dmsetup create more",
        f"echo -n '{DISK_PASSWORD}' | cryptsetup open --key-file - /dev/nvme0n1p2 more",
        "mount -o remount,rw /run/second/low",
        "partx -a /dev/nvme0n1",
        "mount /dev/vda1 /mnt",
        "dd if=/dev/zero of=/root/s bs=1M count=16; mkswap /root/s; swapon /root/s",
        "fallocate -l 16M /home/s; mkswap /home/s; swapon $(losetup -f --show /home/s)",
    ]
    for command in tries:
        code, text = m.execute(f"({command}) 2>&1")
        print(f"REFUSED? {command} -> {code} {text.strip()[-100:]!r}")
        assert code != 0, command
    m.succeed("rm -f /root/s; losetup -D; rm -f /home/s")
    print("disks left in Linux:", m.succeed("lsblk -rno NAME,RO,MOUNTPOINTS").split("\n"))


def end_of(evening, meanwhile=lambda: None):
    "power off in the hidden session. Then both disks have to be the same as when they were closed"
    power_off()
    meanwhile()
    for i in range(300):
        if m.process.poll() is not None:
            break
        try:
            m.send_key("ret")  # the last screen waits for it when it has something to say
            m.screenshot(f"end{evening}-{i:02}")
        except Exception:  # it went off in this moment
            break
        time.sleep(2)
    m.wait_for_shutdown()
    for f in KEPT[:2]:
        pair = [str(d / f"closed{evening}-{f}"), str(d / f)]
        subprocess.run([QEMU_IMG, "compare", *pair], check=True)
    assert (d / f"closed{evening}-vars.fd").read_bytes() == (d / "vars.fd").read_bytes()
    print(f"RESULT evening {evening}: both whole disks and the firmware are unchanged")


def online():
    m.wait_until_succeeds("curl -sI https://l1.example/ -o /dev/null", timeout=900)


# ---- the evenings
with subtest("an ordinary day before"):
    start()
    login()
    typed("clear; echo a normal letter > letter.txt")
    m.wait_until_succeeds("nmcli dev wifi connect Home password 'green umbrella'", timeout=900)
    online()
    m.succeed("timedatectl set-timezone Europe/Berlin")
    # on a busy server the emulator needs longer to find its own devices
    patient = "/etc/systemd/system.conf.d/patient.conf"
    m.succeed(f"install -D /dev/null {patient}; echo '[Manager]' >> {patient}")
    m.succeed(f"echo DefaultDeviceTimeoutSec=1800 >> {patient}")
    assert "systemd-tmpfiles-clean" in timers()[0], "the normal system has its timers"

with subtest("the first evening: new"):
    typed("exit")
    ready_and_click(1)
    screen("Your five words:", tty="9")
    time.sleep(1)
    assert "Program: version 1 of " in show("our screen", tty="9")
    m.screenshot("our-screen")
    typed("new")
    m.wait_for_unit("multi-user.target", timeout=900)
    assert "overlay" in m.succeed("findmnt -no FSTYPE /")
    login()
    online()
    m.succeed("systemctl is-active second-start-save.service")
    print("timers in the hidden session:", timers())
    assert not timers()[0].strip() and "0 timers" in timers()[1], timers()
    typed("clear; sh /run/setup")
    screen("Enter takes these five")
    words = re.search(r"\n +([a-z]+(?:-[a-z]+){4})\s*\n", m.get_tty_text("1"))[1]
    typed("")
    screen("Your five words:")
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
    screen("second address")
    time.sleep(1)
    typed(f"rest:{SECOND}")
    screen("Done[.]|NOT SAVED")
    assert "Done." in show("the end of the setup")
    KEY = re.search(r"key='([^']+)'", m.succeed("cat /run/second/my/key"))[1]
    links = [json.loads((d / f"{k}.json").read_text()) for k in ("l1", "l2")]
    assert links[0] == links[1] and len(links[0]) == 1, links

    typed(f"clear; echo '{LETTER}' > letter.txt; mkdir dotfiles setup; ln -s dotfiles .config")
    m.succeed("echo planted | tee /etc/planted /var/lib/planted /planted; sync")
    before = os.listdir(d / "place1" / "snapshots")
    refused()
    for _ in range(100):  # the save every five minutes comes by itself
        if set(os.listdir(d / "place1" / "snapshots")) - set(before):
            break
        time.sleep(5)
    else:
        raise Exception("no save came by itself")
    print("a save came by itself")
    time.sleep(10)
    typed("echo 'And bring the green umbrella.' >> letter.txt")
    time.sleep(1)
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
    (d / "pub.down").touch()
    publish(0, "2026-01-02")  # somebody sends an old version, and the first place is gone

with subtest("the second evening: only the desktop knows the password of the Wi-Fi"):
    start()
    online()
    m.fail("ls /planted /etc/planted /var/lib/planted")
    ready_and_click(2, private=True, line=LINE.replace("l1.example", "l2.example"))
    screen("Password of", tty="9")
    show("the Wi-Fi of the desktop", tty="9")
    time.sleep(1)
    typed("green umbrela")
    screen(r"not right[\s\S]*Password of", tty="9")
    time.sleep(1)
    typed("green umbrella")
    screen("Your five words:", tty="9")
    time.sleep(1)
    typed("tulip-zzz")
    screen("Not in the list: zzz", tty="9")
    time.sleep(1)
    typed(words.upper(), 0.05)
    screen("Right words|open nothing", tty="9")
    text = show("while the files come", tty="9")
    assert "Right words" in text and "Your five words" not in text, "the words still stand there"
    screen("Here they are", tty="9")
    screen("press Enter", tty="9")
    text = show("the files are there", tty="9")
    assert saved[0] in text, (saved, text)
    assert "OLDER than one that you had before, version 1 of" in text, text
    time.sleep(1)
    typed("")
    m.wait_for_unit("multi-user.target", timeout=900)
    login()
    typed("clear; cat letter.txt; ls -A")
    screen("Dear Mara.*\n.*green umbrella")
    show("the letter in the second evening")
    m.fail("ls /planted")
    m.fail("ls /etc/planted")
    m.fail("ls /var/lib/planted")
    alice = "su - alice -c "
    assert m.succeed(alice + "'cat \"Normal files/letter.txt\"'") == "a normal letter\n"
    m.fail(alice + "'echo more >> \"Normal files/letter.txt\"'")
    assert m.succeed("readlink /home/alice/.config").strip() == "dotfiles"
    refused()
    # what the program has to say during the evening is told once an hour
    m.succeed("rm -f /run/second/my/count")
    m.execute("/run/second/busybox sh /run/second/save-as-person.sh once")
    screen("only in one of your two places")
    typed("clear; echo 'written in the second evening' >> letter.txt")
    # No place answers at the end, for longer than systemd waits. Here that is one minute, not 30
    limit = "/run/systemd/system/poweroff.target.d/overrides.conf"
    m.succeed(f"printf '[Unit]\\nJobTimeoutSec=60s\\n' > {limit}; systemctl daemon-reload")
    limits = m.succeed("systemctl show poweroff.target reboot.target -p JobTimeoutUSec")
    assert limits.count("infinity") == 2, limits
    places[2].kill()

    def nobody_answers():
        time.sleep(150)
        assert m.process.poll() is None, "it went off without the last save"
        m.screenshot("not-saved-yet")
        storage(2, ("ef56gh78", "made-up-2"))

    end_of(2, nobody_answers)
    assert "second evening" in restic(2, "dump", "latest", "/letter.txt")

with subtest("an ordinary day afterwards"):
    start()
    failed = m.succeed("systemctl --failed --plain --no-legend | grep -v wait-online || :")
    assert not failed.strip(), failed
    bad_end = "journalctl -b -q --no-pager | grep -iE 'recover|unclean|corrupt|not properly|dirty'"
    print("words about a bad end in the log:", m.execute(bad_end)[1].strip() or "none")
    m.succeed("grep -q 'normal letter' /home/alice/letter.txt")
    print("history:", m.execute("cat /root/.bash_history /home/alice/.bash_history")[1].split("\n"))
    # the raw opened disks, deleted files and free room too
    marks = [KEY, words, words.replace("-", " "), words.upper(), "made-up-1", "ab12cd34:"]
    marks += ["Dear Mara", "b2sum 1*", NUMBER, "Your hidden files"]
    search = " ".join(f"-e '{x}'" for x in [*marks, "a normal letter"])
    found = m.succeed(
        "sync; cat /dev/mapper/disk /dev/mapper/home /dev/mapper/swap | tr -s '\\000' '\\n' |"
        f" grep -aoF {search} | sort | uniq -c",
        timeout=3000,
    )
    print("found on the opened disks:", found)
    assert "a normal letter" in found, "the search itself does not work"
    assert not any(x in found for x in marks), found
    m.shutdown()
print("RESULT two whole evenings passed")
