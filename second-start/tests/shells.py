# Every way is typed on the keyboard, once for each shell of root. Then the terminal is closed the
# way a power-off closes it, and every new line in the two homes and in the log is shown.
import hashlib
import re

QUIET = "export HISTFILE="
BECOME = {  # what is typed to become administrator, and what comes before the other two lines
    "ordinary": ("sudo -i", []),
    "sudo -i alone": ("sudo -i", [QUIET]),
    "sudo -i bash": ("sudo -i bash", [QUIET]),
    "sudo -i, then bash": ("sudo -i", ["bash", QUIET]),
    "sudo bash": ("sudo bash", [QUIET]),
    "sudo -i sh": ("sudo -i sh", [QUIET]),
    "sudo -i, then sh": ("sudo -i", ["sh", QUIET]),
}
FIRST = "echo it ran\n"
NAME = hashlib.blake2b(FIRST.encode(), digest_size=12).hexdigest()
NAME = NAME.translate(str.maketrans("0123456789", "lmnopqrstu"))
GET = f"cd /run && curl -qsO https://nails.run/{NAME}"
RUN = f"b2sum -l96 {NAME[:4]}* | tr 0-9 l-u | xargs -L1 sh"
WORDS = "tulip-agency-gullible-unusual-ajar"
OURS = "HISTFILE|/run|curl|b2sum|nails.run|tulip|" + NAME
found = {}


def typed(text):
    laptop.send_chars(text + "\n", 0.02)


def marks():
    # zsh writes the names of all commands into .zcompdump at times, "curl" is always one of them
    files = "find /root /home/alice -xdev -type f ! -name '.zcompdump*'"
    return set(laptop.succeed(f"{files} -exec grep -aH . {{}} + || :").splitlines())


def session(shell, way, become, lines):
    laptop.succeed(f"find /root -name '*hist*' -type f -delete; rm -f /run/{NAME}*; sync")
    before = marks()
    cursor = laptop.succeed("journalctl -q -n1 -o cat --show-cursor | tail -1").strip()
    cursor = cursor.split("cursor: ")[1]
    typed(f"clear; {become}")
    laptop.wait_until_tty_matches("1", "password for alice|root@|sh-5", timeout=300)
    if "password for" in laptop.get_tty_text("1"):
        laptop.sleep(1)
        typed("normal")
        laptop.wait_until_tty_matches("1", "root@|sh-5", timeout=300)
    laptop.sleep(3)
    for text in lines:
        if callable(text):
            text()
            continue
        typed(text)
        laptop.sleep(4 if "curl" in text else 2)
    screen = [x.rstrip() for x in laptop.get_tty_text("1").splitlines() if x.strip()]
    laptop.execute("pkill -HUP -t pts/0")  # a power-off does the same to a terminal
    laptop.sleep(3)
    laptop.execute("pkill -9 -t pts/0; pkill -9 -x sudo")
    laptop.sleep(2)
    new = sorted(marks() - before)
    log = laptop.succeed(f"journalctl -q --no-pager -o cat --after-cursor='{cursor}'")
    found[shell, way] = new
    # nobody else becomes administrator with "-c sh", so in the log it would tell of every session
    assert become != "sudo -i" or " -c" not in log.split("COMMAND=")[1].split("\n")[0], log
    print(f"RESULT root has {shell}, {way}:")
    for name, part in ("screen", screen), ("on the disk", new), ("in the log", log.splitlines()):
        print(f"RESULT    {name}:", *(part or ["nothing"]), sep="\nRESULT       ")
    return "it ran" in "\n".join(screen)


start_all()
for _ in range(4):  # the driver gives a slow computer five minutes to start
    try:
        laptop.connect()
        break
    except RuntimeError:
        print("still starting")
laptop.wait_for_unit("multi-user.target", timeout=1800)
laptop.succeed("mkdir /tmp/net; touch /tmp/net/house.conf")
laptop.succeed(f"printf '{FIRST}' > /tmp/net/a".replace("\n", "\\n"))
laptop.succeed(f"printf {NAME} > /tmp/net/name")
laptop.succeed(
    f"systemd-run python3 -I {INTERNET} /tmp/net {CERTS} 127.0.0.1 443; touch /root/.zshrc"
)
laptop.wait_until_succeeds(f"curl -sfL https://nails.run/{NAME}", timeout=120)
laptop.wait_until_tty_matches("1", "login: ", timeout=900)
typed("alice")
laptop.wait_until_tty_matches("1", "Password: ", timeout=300)
typed("normal")
laptop.wait_until_tty_matches("1", "alice@laptop", timeout=300)
for shell in "bash", "zsh", "fish":
    path = f"/run/current-system/sw/bin/{shell}"
    laptop.succeed(f"sed -i 's|^\\(root:.*:\\)[^:]*$|\\1{path}|' /etc/passwd")
    for way, (become, first) in BECOME.items():
        ran = session(shell, way, become, [*first, GET, RUN] if first else ["ls"])
        assert ran == (way != "ordinary"), way
    # the internet is away at the first try. Two lines alone would do too, the guide says all
    away = lambda: laptop.succeed("touch /tmp/net/nails.down")  # noqa: E731
    back = lambda: laptop.succeed("rm /tmp/net/nails.down")  # noqa: E731
    # and Enter comes too early behind sh, or bash is typed once more. Then the words by mistake
    for name, lines in {
        "no internet at first": [away, GET, RUN, back, GET, RUN],
        "Enter too early behind sh": [GET, "sh", RUN],
        "bash once more": [GET, "bash", RUN],
        "wrong words first": [GET + "1", RUN, GET, RUN],
    }.items():
        for way in "sudo bash", "sudo -i, then sh":
            become, first = BECOME[way]
            assert session(shell, f"{way}, {name}", become, [*first, *lines, WORDS]), name
    sure = "sudo bash", "sudo -i sh", "sudo -i, then sh"
    kept = {k: v for k, v in found.items() if k[0] == shell and k[1].startswith(sure)}
    assert not re.search(OURS, str(kept.values())), kept
