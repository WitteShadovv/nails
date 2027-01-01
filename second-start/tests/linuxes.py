"""The public lines on every Linux, typed by an ordinary person at a terminal, with the sudo, the
curl, the shell and the ssh-keygen of that Linux. Behind them comes a small signed program that says
"started", because the real one is for few of them. Where the ssh-keygen is older than 10.6 openssl
checks the same signature. Where that is older than 3.5 too nothing may start and the person has to
read why. Run it as root on a rented computer that has 10.6 itself:
  python3 -I linuxes.py SIGNED CERTS INTERNET NEW-KEY FOLDER
SIGNED is what "nix-build second-start -A signed" makes, INTERNET is internet.py, NEW-KEY is
maker/new-key.sh, and FOLDER holds one unpacked Linux with sudo in it, and with coreutils and findutils on Alpine.
Nothing in it is changed. It has no net but the pretended one, and the real /run of a desktop has more
in it."""

import os
import pty
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

SIGNED, CERTS, INTERNET, NEW_KEY, LINUX = map(os.path.realpath, sys.argv[1:6])
W, ROOT, NET = "/mnt/w", "/mnt/w/root", "/mnt/w/net"
CA = {  # where each Linux takes a new name authority, and how it is told
    "etc/pki/ca-trust/source/anchors": "update-ca-trust",
    "etc/ca-certificates/trust-source/anchors": "update-ca-trust",
    "etc/pki/trust/anchors": "update-ca-certificates",
    "usr/local/share/ca-certificates": "update-ca-certificates",
}


def sh(command):
    return subprocess.run(
        command,
        shell=True,
        text=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        errors="replace",
    ).stdout


def world():
    os.unshare(os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWPID | os.CLONE_NEWUTS)
    socket.sethostname("laptop")
    if child := os.fork():
        sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
    sh("mount --make-rprivate /; ip link set lo up; mount -t tmpfs t /mnt")
    os.makedirs(NET)
    for x in "up", "work", "root":
        os.mkdir(f"{W}/{x}")
    sh(f"mount -t overlay -o lowerdir={LINUX},upperdir={W}/up,workdir={W}/work o {ROOT}")
    sh(
        f"mount -t proc p {ROOT}/proc; mount --rbind /dev {ROOT}/dev; mount -t tmpfs -o mode=755 t {ROOT}/run"
    )
    names = "localhost laptop nails.run start.nails.run raw.githubusercontent.com gitlab.com other.example"
    open(f"{ROOT}/etc/hosts", "w").write(f"127.0.0.1 {names}\n")
    place, tell = next(x for x in CA.items() if os.path.isdir(f"{ROOT}/{x[0]}"))
    shutil.copy(f"{CERTS}/ca.crt", f"{ROOT}/{place}/made-up.crt")
    sh(f"chroot {ROOT} {tell}")
    sh(f"chroot {ROOT} useradd -m -s /bin/bash alice")
    sh(f"(echo alice:normal; echo root:normal) | chroot {ROOT} chpasswd")
    if not os.path.exists(
        f"{ROOT}/usr/etc/sudoers"
    ):  # that of openSUSE asks for the password of root
        open(f"{ROOT}/etc/sudoers", "a").write("\nalice ALL=(ALL:ALL) ALL\n")
    sh(f"ssh-keygen -q -t mldsa44-ed25519 -N '' -C '' -f {W}/new")
    sh(f"cd {W}; for k in old1 old2; do ssh-keygen -q -t ed25519 -N '' -C '' -f $k; done")
    for key in "key1", "key2", "key3", "key1.pub", "key2.pub", "key3.pub":
        shutil.copy(f"{SIGNED}/{key}", f"{W}/{key}")
        os.chmod(f"{W}/{key}", 0o600)
    os.makedirs(NET, exist_ok=True)
    shutil.copy(f"{SIGNED}/a", f"{NET}/a")  # it reads the address in there when it starts
    subprocess.Popen([sys.executable, "-I", INTERNET, NET, CERTS, "127.0.0.1", "443"])
    time.sleep(1)


START = open(os.path.join(os.path.dirname(NEW_KEY), "../start.sh")).read()
COUNT = START[START.index("# what every place sent") : START.index("look; wifi_password")]


def program(version, word="started"):
    "it talks to the person over /dev/tty like the real one, because xargs gives it no other input"
    talk = f"stty -echo; stty echo; test $(id -u) = 0 && echo; echo '  {word}, version {version}'"
    talk = COUNT.replace("say ", "echo ") + talk
    return f"VERSION={version} DATE=2027-01-01\n({talk}) < /dev/tty > /dev/tty\n"


def sign(text, *keys, purpose="second-start"):
    seal = f"ssh-keygen -q -Y sign -n {purpose} -f {W}/"
    seals = [
        subprocess.run(
            seal + k, shell=True, input=text, text=True, check=True, stdout=subprocess.PIPE
        )
        for k in keys
    ]
    return "".join(x.stdout for x in seals) + text


def net(*down, **files):
    sh(f"find {NET} -mindepth 1 -delete")
    for name, text in ({"a": open(f"{SIGNED}/a").read(), "name": NAME} | files).items():
        file = f"{NET}/{name.replace('_', '/')}"
        os.makedirs(os.path.dirname(file), exist_ok=True)
        open(file, "w").write(text)
    for name in down:
        open(f"{NET}/{name}", "w").close()


# what a shell sends for colors and titles and nobody sees
SIGNS = r"\x1b\[[?0-9;]*[a-zA-Z]|\x1b\][^\a]*\a|\x1b[=>]|\x1b[()][A-Z0-9]|[\x0e\x0f]"


def person(lines, limit=60):
    "types the lines after one another, each when the shell asks for one, and the password"
    child, file = pty.fork()
    if child == 0:
        for x in (
            signal.SIGINT,
            signal.SIGQUIT,
            signal.SIGHUP,
        ):  # else deaf when it runs with & or nohup
            signal.signal(x, signal.SIG_DFL)
        os.chroot(ROOT)
        os.chdir("/")
        os.execvp("su", ["su", "-", "alice"])
    text, looked, steps, end = "", 0, [*lines, *["exit"] * 4], time.time() + limit
    while time.time() < end:
        if select.select([file], [], [], 0.05)[0]:
            try:
                text += os.read(file, 65536).decode(errors="replace")
            except OSError:
                break
        new = re.sub(SIGNS, "", text[looked:])
        if re.search(r"(?i)password[^\n]*: ?$", new):
            answer = "normal"
        elif steps and re.search(r"[$#>] ?$", new):
            answer = steps.pop(0)
        elif steps and steps[0] in ("\x03", "\x1c") and "Looking for" in new:
            answer = steps.pop(0)
        else:
            continue
        looked = len(text)
        time.sleep(0.1)
        os.write(file, answer.encode() + b"\n" * (answer not in ("\x03", "\x1c")))
    os.close(file)
    subprocess.run(["pkill", "-9", "-s", str(child)])
    os.waitpid(child, 0)
    text = re.sub(SIGNS, "", text)
    return text.replace("\r\n", "\n")


world()
quiet, get, last = open(f"{SIGNED}/line").read().strip().split("\n")
NAME = get[-24:]
version = sh(f". {ROOT}/etc/os-release; echo $PRETTY_NAME").strip()
if "Alpine" in version:
    quiet += ";sh"  # its sh looks at HISTFILE only when it starts
LINES = ["sudo -i", "sh", quiet, get, last]
P = "export P=https://other.example/b"
elsewhere = [*LINES[:3], get.replace("nails.run", "other.example"), P, last]
old, new, bad = (
    sign(program(1), "key1", "key2"),
    sign(program(2), "key2", "key3"),
    program(9, "STRANGER"),
)
sh(f"cd {W}; sh {NEW_KEY} {SIGNED}/a 3 key1.pub new.pub > between")
between = sign(open(f"{W}/between").read(), "key2", "key3")
behind = sign(program(4), "key3", "new", purpose="second-start-2")
only, nothing = "Only 2 of 3", "no program with the right signatures came"
too_old = "Nothing was started. This Linux is too old for it"
shutil.copy(f"{W}/key1.pub", f"{ROOT}/run/key.pub")
KNOWS = "ssh-keygen -lf /run/key.pub", "openssl genpkey -algorithm ML-DSA-44"
knows = [
    not subprocess.run(["chroot", ROOT, *x.split()], capture_output=True).returncode for x in KNOWS
]
keygen = subprocess.run(
    ["chroot", ROOT, "ssh", "-V"], capture_output=True, text=True
).stderr.strip()
able = knows[0] or knows[1] and bool(re.match(r"OpenSSH_10\.[0-5]p", keygen))  # see first.sh
changed = old.replace("started", "STRANGER")
program_first = program(1) + sign("", "key1", "key2")
CASES = [  # name, lines, what is on the net, what has to be on the screen
    ("the newest one of three", LINES, ["b"], {"b": new, "start_b": old}, "started, version 2", only),
    ("one place says nothing", LINES, ["raw.silent"], {"b": old}, "started, version 1", only),
    ("one place sends without an end", LINES, ["raw.endless"], {"b": old}, "started, version 1", only),
    ("one stolen key", LINES, [], {"b": sign(bad, "key1", "key1")}, nothing),
    ("the same maker twice", LINES, [], {"b": sign(program(1), "key2", "key2")}, nothing),
    ("one signature", LINES, [], {"b": sign(program(1), "key1")}, nothing),
    ("changed", LINES, [], {"b": changed}, nothing),
    ("two old signatures", LINES, [], {"b": sign(program(1), "old1", "old2")}, nothing),
    ("a new one and an old one", LINES, [], {"b": sign(program(1), "key1", "old1")}, nothing),
    ("an old one and a new one", LINES, [], {"b": sign(program(1), "old1", "key1")}, nothing),
    ("the program before the signatures", LINES, [], {"b": program_first}, nothing),
    ("no signature", LINES, [], {"b": program(1)}, nothing),
    ("no program at all", LINES, [], {}, nothing),
    ("the two makers the other way round", LINES, [], {"b": sign(program(1), "key2", "key1")}, "started, version 1"),
    ("a stranger's first file", LINES, [], {"a": bad, "b": old}, "o such file"),
    ("a lost key was replaced", LINES, [], {"b": between, "b2": behind}, "started, version 4"),
    ("everything gone, a new address", elsewhere, ["nails.down", "start.down", "raw.down", "gitlab.down"],
     {"other_a": open(f"{SIGNED}/a").read(), "other_b": old}, "started, version 1", "Only 1 of 4"),
    ("Ctrl C while it looks", [*LINES, "\x03"], ["raw.silent"], {"b": old}, "Looking for"),
    ("Ctrl \\ while it looks", [*LINES, "\x1c"], ["raw.silent"], {"b": old}, "Looking for"),
]  # fmt: skip
shell = os.path.basename(sh(f"chroot {ROOT} readlink -f /bin/sh").strip())
sudo = sh(f"chroot {ROOT} sudo --version 2>&1").split("\n")[0]
keygen = f"{keygen[:24]}, ssh-keygen {'knows' if knows[0] else 'does not know'} it, openssl {'does' if knows[1] else 'not'}"
print(f"=== {version}: sh is {shell}, {sh(f'chroot {ROOT} curl --version')[:11]}, {keygen}, {sudo}")
wrong = 0
for name, lines, down, files, *right in CASES:
    net(*[x for x in down if "." in x], **files)
    begin = time.time()
    if (
        not able
        and name != "a stranger's first file"
        and "while it" not in name
        and (files or down)
    ):
        right = [too_old]  # whatever lies on the net
    text = person(lines)
    left = {x for x in os.listdir(f"{ROOT}/run") if x.startswith("y.") or x == NAME}
    ok = (
        all(x in text for x in right)
        and "STRANGER," not in text
        and (able or "started, version" not in text)
        and (too_old in text) == (too_old in right)
        and (only in text) == (only in right)
    )
    ok &= not left or name == "a stranger's first file"
    kept = sh(f"grep -rlaE 'b2sum|nails.run|{NAME}' {ROOT}/root {ROOT}/home")
    ok &= not kept
    wrong += not ok
    print(f"{'ok   ' if ok else 'WRONG'} {name} ({time.time() - begin:.0f} s)", left or "", kept)
    if not ok or os.environ.get("SHOW"):
        print("      " + text.replace("\n", "\n      "))
    sh(f"rm -f {ROOT}/run/{NAME}")
net(b=old)
for tool in "ssh-keygen", "curl", "openssl":  # what does the person read when it is not installed?
    path = sh(f"chroot {ROOT} sh -c 'readlink -f $(command -v {tool})'").strip()
    if not path:
        continue
    os.rename(ROOT + path, f"{ROOT}{path}.away")
    print(f"      without {tool}:" + person(LINES).split("cd /run")[-1].replace("\n", "\n        "))
    os.rename(f"{ROOT}{path}.away", ROOT + path)
print(f"=== {version}: {'all ok' if not wrong else f'{wrong} WRONG'}")
sys.exit(bool(wrong))
