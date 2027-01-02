# What the two sessions of sessions.py leave out. Every story is a run of its own on the same laptop,
# and STORY says which one. After each session both whole disks are compared, and at the end the
# opened disks are searched on an ordinary day.
#   zsh      Zoe, whose login shell is zsh like that of root. One place of the program is gone, the
#            first session brings no files, and in the second one the first storage company takes the
#            call and says nothing
#   fish     Finn, whose login shell is fish like that of root. The plug is pulled in the middle of a
#            save, and in the next session our own computer is gone, with a link service and one
#            place of the program
#   change   new words in the first session, the old files are deleted in the second one. The first one
#            ends with "Restart", and a program of the person needs its time to end. Its Wi-Fi is one of a
#            university, that wants a name too
#   nothing  "new" and no setup. Nothing is saved, and nothing may stay. The Wi-Fi belongs to alice
#            alone, and our page does not ask for its password
#   gone     big files, together more than the hidden home can hold, and files made with sudo. The
#            place that the big ones come from goes away in the middle, and in the third session it
#            is back
#   vpn      a VPN that alice clicks on, then one that comes by itself, with Tor beside it. Nothing of
#            ours goes beside them, counted at the router, also not at the last save. In the second session
#            our own Tor goes through it too
#   tor      our own Tor: chosen in the first session, forgotten in the two others. What the router sees
#            of the hidden side beside it, from the click to the last save, also of programs with full rights
#   desktop  only the eyes, the mouse and the keyboard of a person, on a laptop of image.sh with GNOME or KDE:
#            its login, its terminal, its questions and its menu. The other stories read and type text
#            screens, so they saw neither a page on a dark screen nor a desktop that took no click
import hashlib
import signal
from concurrent.futures import ThreadPoolExecutor

PERSON, UID = {"zsh": ("zoe", 1001), "fish": ("finn", 1002)}.get(STORY, ("alice", 1000))
# what the timer does every five minutes. Not with systemd-run, a service sees only the normal home
# and in the group of Linux where it runs, or it would not go through Tor
AS_TIMER = "echo 0 > /sys/fs/cgroup/second.slice/second-start-save.service/cgroup.procs; "
TIMER = (
    AS_TIMER + "setsid /run/second/busybox sh /run/second/save-as-person.sh once > /dev/null 2>&1 &"
)
marks = [
    LINE.split("\n")[-1],
    NAME,
    "Type your five words",
    "nails.run",
    ACCOUNT,
]
marks += ["nailsrun.uber.space", "made-up-1", "made-up-2", "ab12cd34", "Dear Mara"]


def ordinary_day():
    start()
    m.wait_for_unit("multi-user.target", timeout=900)
    m.succeed(f"install -d -m 700 -o {PERSON} -g users /home/{PERSON}")  # only Alice has one so far
    login()
    if STORY != "desktop":
        m.succeed(
            f"loginctl enable-linger {PERSON}"
        )  # programs of the person start without a login

    def letter():
        typed("clear; echo a normal letter > letter.txt")
        m.wait_until_succeeds(f"grep 'a normal letter' /home/{PERSON}/letter.txt", timeout=30)

    insist(letter)  # the welcome of Ubuntu takes the keyboard away for a moment
    for x in "house", "backdoor":
        drop = f"/etc/systemd/system.control/{x}.service.d/second-start.conf"
        m.succeed(f"install -D -m 644 /dev/null {drop}")
    m.wait_until_succeeds("nmcli dev wifi connect Home password 'green umbrella'", timeout=900)
    online()
    typed("exit")


def before(session):
    "both disks a moment before the public line, to see which files an ordinary power-off changes"
    m.succeed("sync")
    m.send_monitor_command("stop")
    for f in KEPT:
        shutil.copy(d / f, d / f"before{session}-{f}")
    m.send_monitor_command("cont")


def our_screen(answer):
    first_page()
    m.fail(f"pgrep -u {PERSON}")  # so none of them sees an empty home
    give(answer, 0.05)


def new_session():
    our_screen("new")
    m.wait_for_unit("multi-user.target", timeout=900)
    login()
    online()


def with_words(words, silent=False):
    our_screen(words)
    page = (
        "Tor does not answer here"  # that of the test begins at the same moment. Enter tries again
    )
    while page in (text := ours(f"You last saved on|open nothing|did not work|{page}")):
        give("")
    assert "You last saved on" in text, text
    m.screenshot("last-saved")
    if window:
        click(1320 if silent else 600, 740)  # "Yes" stands on the right when a place is silent
    else:
        give("on" if silent else "")  # Fedora, see picture()
    m.wait_for_unit("multi-user.target", timeout=900)
    login()
    return text


def answer(question, text):
    screen(question)
    time.sleep(1)
    typed(text)


def key():
    "what opens the files, only for the test. It may never lie on a disk"
    now = re.search(r"key='([^']+)'", m.succeed("cat /run/second/my/key"))[1]
    if now not in marks:
        SECRETS.append(now.encode())
        marks.append(now)
    return now


def new_words_and_places(*addresses):
    screen("Enter takes these five")
    words = re.search(r"\n +([a-z]+(?:-[a-z]+){4})\s*\n", m.get_tty_text("1"))[1]
    marks.extend([words, words.replace("-", " "), words.upper()])
    SECRETS.append(words.encode())
    typed("")
    answer(r"Step 2 of 3[\s\S]*Your five words:", words)
    answer("The address:", f"rest:{addresses[0]}/")
    screen("Done[.]|Not saved yet|CAREFUL")
    assert "Done." in show("the end of the setup"), m.execute("cat /run/second/my/said-setup")[1]
    for x in addresses[1:]:
        typed("clear; sh /run/setup second")
        answer("The second address", f"rest:{x}")
        screen("both companies|Not saved yet")
        assert "both companies" in show("the second place")
    return words


def save():
    "like the save every five minutes, with the login shell of the person. What it says comes back"
    # On a slow computer the save of the timer would run beside this one. So the timer waits, but never
    # in the middle of a save
    timer = int(m.succeed("systemctl show -P MainPID second-start-save"))
    assert timer > 1, "there is no timer"
    asleep = f"pgrep -P {timer} -f 'sleep 300'"
    m.wait_until_succeeds(f"kill -STOP {timer}; {asleep} || {{ kill -CONT {timer}; false; }}", 1800)
    m.succeed("rm -f /run/second/my/count")  # it tells some things only once an hour
    busybox = "/run/second/busybox"
    command = f"{busybox} su {PERSON} -c 'cd; exec {busybox} sh /run/second/save.sh once'"
    said = " ".join(m.succeed(f"({AS_TIMER} {command}) < /dev/null 2>&1", timeout=1800).split())
    m.succeed(f"kill -CONT {timer}")
    print("the save says:", said or "nothing")
    return said


def home(command):
    return m.succeed(f"cd /home/{PERSON} && {command}")


def last_day():
    "nothing of ours on the opened disks, deleted files and free room too"
    start()
    # the start picture of the normal system crashes on a very slow emulator now and then
    failed = m.succeed(
        "systemctl --failed --plain --no-legend | grep -vE 'wait-online|plymouth-start' || :"
    )
    assert not failed.strip(), failed
    assert home("cat letter.txt") == "a normal letter\n"
    hosts = f"/home/{PERSON}/.*history /home/{PERSON}/.local/share/fish/fish_history"
    print("history:", m.execute(f"tail -n 99 /root/.*history {hosts}")[1].split("\n"))
    search = " ".join(f"-e '{x}'" for x in [*marks, "a normal letter"])
    found = m.succeed(
        "sync; cat $(lsblk -rnpo NAME,TYPE | awk '/ crypt$/ {print $1}' | sort -u) | tr -s '\\000' '\\n' |"
        f" grep -aoF {search} | sort | uniq -c",
        timeout=3600,
    )
    print("found on the opened disks:", found)
    assert "a normal letter" in found, "the search itself does not work"
    assert not any(x in found for x in marks), found
    m.shutdown()


def zsh():
    global KEY
    with subtest("the program lies at one place only, and the first session brings no files"):
        (d / "start.down").touch()
        before(1)
        ready_and_click(1, places_gone=True)
        (d / "start.down").unlink()  # a link service lies there too, and the setup wants both
        new_session()
        typed("clear; sh /run/setup")
        words = new_words_and_places(FIRST, SECOND)
        KEY = key()
        print("the home:", home("ls -lA").split("\n"))
        end_of(1)
        for n in 1, 2:
            print(f"saved at place {n}:", restic(n, "ls", "latest").split("\n"))
            assert "/Normal files/" not in restic(n, "ls", "latest")
    with subtest("the first company takes the call and says nothing"):
        places[1].send_signal(signal.SIGSTOP)
        start()
        online()
        login()
        typed("exit")
        ready_and_click(2, places_gone=False)
        text = with_words(words, silent=True)
        assert "Your first storage place gives no files now" in text, text
        typed(f"clear; echo '{LETTER}' > letter.txt; ls -A")
        time.sleep(3)
        show("the home in the second session")
        assert "only in one of your two places" in save()
        end_of(2)
        assert restic(2, "dump", "latest", "/letter.txt") == LETTER + "\n"
        places[1].send_signal(signal.SIGCONT)
        assert "letter.txt" not in restic(1, "ls", "latest")


def fish():
    global KEY
    with subtest("the plug is pulled in the middle of a save"):
        before(1)
        ready_and_click(1)
        new_session()
        typed("clear; sh /run/setup")
        words = new_words_and_places(FIRST, SECOND)
        KEY = key()
        typed(f"clear; echo '{LETTER}' > letter.txt; ls -A")
        time.sleep(3)
        show("the home in the first session")
        assert save() in ("", "Now your files are saved.")
        first = restic(1, "dump", "latest", "/.saved").split("\n")[0]
        home("head -c 300M /dev/urandom > film; chown finn: film")
        size = lambda: sum(  # noqa: E731
            f.stat().st_size for f in (d / "place1").rglob("*") if f.is_file()
        )
        saves, empty = sorted(os.listdir(d / "place1" / "snapshots")), size()
        m.succeed(TIMER)
        time.sleep(20)
        show("a save right after another one says")
        while (arrived := size() - empty) < 60 << 20:
            time.sleep(0.2)
        m.crash()
        print(f"the plug was pulled when {arrived >> 20} MB of 300 had arrived")
        assert sorted(os.listdir(d / "place1" / "snapshots")) == saves, "the save was done already"
        print("locks left at the place:", len(os.listdir(d / "place1" / "locks")))
        unchanged(1)
    with subtest("the next session has the save before it, and our own computer is gone"):
        (d / "start.down").touch()
        start()
        online()
        login()
        typed("exit")
        ready_and_click(2, places_gone=True)
        text = with_words(words)
        assert first in text, (first, text)
        assert home("cat letter.txt") == LETTER + "\n"
        print("the home:", home("ls -lA").split("\n"))
        m.fail(f"test -e /home/{PERSON}/film")
        typed("clear; echo 'after the plug' >> letter.txt")
        time.sleep(1)
        # it saves again, although the pulled plug left a lock. The link service of that computer is gone too
        assert (
            save().removeprefix("Now your files are saved. ").startswith("Two websites should know")
        )
        end_of(2)
        for n in 1, 2:
            assert "after the plug" in restic(n, "dump", "latest", "/letter.txt")
            restic(n, "check", "--read-data")


def university():
    "a Wi-Fi that wants a name too, like eduroam. It belongs to alice alone, and the certificate lies in her home"
    conf = (
        (d / "house.conf")
        .read_text()
        .replace("ssid=Home", "ssid=eduroam")
        .replace("WPA-PSK", "WPA-EAP")
    )
    conf = re.sub(
        "wpa_passphrase=.*\n", "ieee8021x=1\neap_server=1\neap_user_file=/run/house.users\n", conf
    )
    conf += "".join(f"{x}=/run/house.pem\n" for x in ("ca_cert", "server_cert", "private_key"))
    # not the other certificate, it has names that are looked for on the disks, and Linux logs them
    pem = [open(f"{CERTS}/ca.{x}").read() for x in ("crt", "key")]
    conf += "".join(f"#pem {x}\n" for x in "".join(pem).splitlines())
    conf += '#users "alice@uni.example" PEAP\n#users "alice@uni.example" MSCHAPV2 "velvet radish: 83" [2]\n'
    m.succeed(f"cat > /home/alice/ca.pem << 'E'\n{pem[0]}E")
    wants = "wifi-sec.key-mgmt wpa-eap 802-1x.eap peap 802-1x.phase2-auth mschapv2 802-1x.identity alice@uni.example"
    wants += " 802-1x.password 'velvet radish: 83' 802-1x.ca-cert /home/alice/ca.pem"
    m.succeed(
        f"nmcli con add type wifi ssid eduroam connection.permissions user:alice {wants}; sync"
    )
    (d / "house.conf").write_text(conf)


def change():
    global KEY
    with subtest("new words in the first session"):
        house = (d / "house.conf").read_text()
        university()
        before(1)
        ready_and_click(1)
        new_session()  # our first page is the one for the words, so the Wi-Fi is there
        typed(f"clear; echo '{LETTER}' > letter.txt; sh /run/setup")
        old_words = new_words_and_places(FIRST)
        KEY = old_key = key()
        assert LETTER in restic(1, "dump", "latest", "/letter.txt")
        typed("clear; sh /run/setup change")
        answer("Your five words:", old_words)
        words = new_words_and_places(SECOND)
        KEY = new_key = key()
        assert new_key != old_key and words != old_words
        assert LETTER in restic(2, "dump", "latest", "/letter.txt")
        typed("clear; sh /run/setup empty")
        screen("Not yet[.] First open a session")
        typed("clear; echo 'after the change' >> letter.txt")
        # longer than the last save takes, and less than the half minute that a program gets to end
        slow = "/run/second/bin/sleep 20; echo bye > bye.txt"
        typed(
            f"systemd-run --user -p ExecStop='/bin/sh -c \"{slow}\"' sleep 9999; systemctl --user list-units 'run-*'"
        )
        screen("active +running")
        end_of(1, restart=True)
        (d / "house.conf").write_text(house)
        assert "after the change" in restic(2, "dump", "latest", "/letter.txt")
        assert restic(2, "dump", "latest", "/bye.txt") == "bye\n"
        KEY = old_key
        assert "after the change" not in restic(1, "dump", "latest", "/letter.txt")
    with subtest("the old files are deleted in the second session"):
        start()
        online()
        login()
        typed("exit")
        ready_and_click(2, places_gone=False)
        with_words(words)
        KEY = new_key
        assert key() == new_key
        assert "after the change" in home("cat letter.txt")
        typed("clear; sh /run/setup empty")
        answer("Your five words:", old_words)
        screen("Three things are left|Not all old files|did not let me|that did not come along")
        assert "Three things are left" in show("the end of the emptying")
        left = [str(x.relative_to(d / "place1")) for x in (d / "place1").rglob("*") if x.is_file()]
        print("files left at the old place:", left)
        assert not left, left
        end_of(2)
        assert "after the change" in restic(2, "dump", "latest", "/letter.txt")
        restic(2, "check", "--read-data")


def nothing():
    with subtest("new, and then no setup"):
        # Linux joins it only while alice is there. So the password has to come along
        m.succeed("nmcli con modify Home connection.permissions user:alice")
        before(1)
        ready_and_click(1)
        new_session()  # our first page is the one for the words, so the Wi-Fi is there
        typed(f"clear; echo '{LETTER}' > letter.txt")
        assert "Nothing is saved yet" in save()
        end_of(1)
        for n in 1, 2:
            there = (d / f"place{n}").exists() and os.listdir(d / f"place{n}")
            assert not there, there


def film(name, size):
    "a big file of the person. Gives back its sum"
    return home(f"head -c {size}M /dev/urandom > {name}; chown {PERSON}: {name}; sha256sum {name}")


def saved(n, name):
    env = dict(os.environ, RESTIC_REPOSITORY=str(d / f"place{n}"), RESTIC_PASSWORD=KEY)
    dump = [RESTIC, "--no-cache", "-q", "dump", "latest", f"/{name}"]
    with subprocess.Popen(dump, env=env, stdout=subprocess.PIPE) as p:
        return f"{hashlib.file_digest(p.stdout, 'sha256').hexdigest()}  {name}\n"


def person(command):
    return m.succeed(f"su - {PERSON} -c '{command}'")


def gone():
    global KEY
    room = "df -BM /home | awk 'END {print $3 + 0}'"
    with subtest("big files, and files made with sudo"):
        before(1)
        ready_and_click(1)
        new_session()
        typed("clear; sh /run/setup")
        words = new_words_and_places(FIRST, SECOND)
        KEY = key()
        typed(f"clear; echo '{LETTER}' > letter.txt")
        sums = [film("one", 500), film("two", 100)]
        sudo = "echo normal | sudo -S sh -c"
        person(f'{sudo} "echo from root > by-root; mkdir folder; echo inside > folder/inside"')
        person(f'{sudo} "umask 077; echo closed > closed"')
        assert re.search("not allowed to read them: .*closed", save())
        end_of(1)
        for n in 1, 2:
            assert saved(n, "one") + saved(n, "two") == "".join(sums)
    with subtest("the place of the big files goes away in the middle"):
        start()
        online()
        login()
        typed("exit")
        ready_and_click(2, places_gone=False)
        assert "Big files come when you open them" in with_words(words)
        print("the home:", home("ls -lAR . | head -40; df -BM /home; free -m"))
        assert int(m.succeed(room)) < 10
        text = person("echo more >> folder/inside; cat by-root folder/inside closed; rm by-root")
        assert text == "from root\ninside\nmore\nclosed\n", text
        assert home("sha256sum one") == sums[0]
        whole = int(m.succeed("df -BM /home | awk 'END {print $2 + 0}'"))
        sums.append(film("three", whole - 500))  # 100 MB more than the hidden home can hold
        assert save() in ("", "Now your files are saved.")
        print("memory:", m.succeed("df -BM /home; free -m"))
        places[1].send_signal(signal.SIGSTOP)
        begun = time.time()
        code, text = m.execute(f"cd /home/{PERSON}; timeout 300 sha256sum two 2>&1", timeout=400)
        print(f"a big file without its place: {code} after {time.time() - begun:.0f} s, {text}")
        assert code not in (0, 124), text
        typed("clear; echo 'without the first place' >> letter.txt")
        time.sleep(1)
        assert "only in one of your two places" in save()
        places[1].send_signal(signal.SIGCONT)
        m.wait_until_succeeds(f"cd /home/{PERSON}; sha256sum two | grep '{sums[1].strip()}'", 300)
        places[1].kill()
        end_of(2)
        assert "without the first place" in restic(2, "dump", "latest", "/letter.txt")
        assert [saved(2, x) for x in ("one", "two", "three")] == sums
        assert "by-root" not in restic(2, "ls", "latest")
    with subtest("the place is back and gets what it missed"):
        storage(1, ("ab12cd34", "made-up-1"))
        start()
        online()
        login()
        typed("exit")
        ready_and_click(3, places_gone=False)
        with_words(words)
        assert "without the first place" in home("cat letter.txt")
        assert int(m.succeed(room)) < 10
        assert save() in ("", "Now your files are saved.")
        assert [home(f"sha256sum {x}") for x in ("one", "two", "three")] == sums
        end_of(3)
        for n in 1, 2:
            assert [saved(n, x) for x in ("one", "two", "three")] == sums
            restic(n, "check", "--read-data")


def vpn():
    global KEY, login
    begun = 0
    ask_for = "nails[.]run|nailsrun|repo[.]example|githubusercontent|203[.]0[.]113[.][234][.]443"

    def beside(when, vpn=True):
        "what went beside the VPN since the last look, as the router saw it. Nothing of it may be ours"
        nonlocal begun
        time.sleep(5)
        packets = [x for x in m.full_console_log if re.search("OPEN .* IP ", x)]
        packets, begun = packets[begun:], len(packets)
        print(f"BESIDE THE VPN, {when}: {len(packets)}", *packets[:60], sep="\n    | ")
        assert not vpn or not [x for x in packets if re.search(ask_for, x)], when
        return packets

    def meter():
        "one packet beside the VPN on purpose. When the router does not see it, no number here counts"
        beside("before the packet on purpose")
        m.succeed("ping -c 1 -W 9 -I $(ls /sys/class/net | grep -m 1 wl) 192.168.1.1")
        assert "echo request" in str(beside("the packet on purpose")), "the meter is blind"

    def way_out():
        return re.search(r" dev (\S+)", m.succeed("ip route get 1.1.1.1"))[1]

    def by_hand():
        "alice clicks on her VPN. Only she may use it, as desktops like it"
        only_login()
        m.succeed(
            "nmcli con modify office connection.permissions user:alice; nmcli -w 90 con up office"
        )
        assert way_out() == "office"

    def last_save(session, kind, *units):
        "the power-off. These services of the normal system have to stay until all is saved"
        assert m.succeed(f"systemctl is-active {' '.join(units)}").split() == ["active"] * len(
            units
        )
        names = m.succeed(f"systemctl show -P Description {' '.join(units)}").split("\n")
        logged = len(m.full_console_log)
        end_of(session)
        beside(f"THE LAST SAVE with {kind}")
        ended = [x for x in m.full_console_log[logged:] if "Stopp" in x]
        print("ended before the laptop went off:", *ended, sep="\n    | ")
        assert ended and not [x for x in ended for name in names if name and name in x]

    with subtest("a VPN of the desktop, that the hidden session brings back"):
        ends = f"[Interface]\nPrivateKey={VPN_KEY}\nAddress=10.66.0.2/32\nDNS=10.66.0.1\n"
        ends += f"[Peer]\nPublicKey={VPN_PEER}\nAllowedIPs=0.0.0.0/0\nEndpoint=192.168.1.1:51820\n"
        m.succeed(f"umask 77; echo '{ends}' > /run/office.conf")
        m.succeed("nmcli con import type wireguard file /run/office.conf && rm /run/office.conf")
        # without the line of LOSSES.md for the names, restic asks the router too when the name server of
        # the VPN refuses a question. This one refuses all for the newer kind of address
        m.succeed("nmcli con modify office connection.autoconnect no ipv4.dns-priority -50")
        m.succeed("nmcli con down office || :")
        before(1)
        only_login, login = login, by_hand
        beside("the normal system before its VPN", vpn=False)
        meter()
        ready_and_click(1)
        login = only_login
        first_page()
        beside("the public lines, the closing and our first page")
        m.succeed("cd /run/second/my; mv vpn kept; echo on > vpn")  # it can't come back so far
        give("new", 0.05)
        ours("It was on when you typed")
        m.screenshot("no-vpn")
        beside("our page without the VPN")
        assert way_out() != "office"
        m.succeed("cd /run/second/my; mv kept vpn")
        give("")
        m.wait_for_unit("multi-user.target", timeout=900)
        login()
        online()
        assert way_out() == "office"
        meter()
        typed("clear; sh /run/setup")
        words = new_words_and_places(FIRST, SECOND)
        KEY = key()
        typed(f"clear; echo '{LETTER}' > letter.txt")
        assert save() in ("", "Now your files are saved.")
        m.succeed("nmcli con down office")
        assert "NOT SAVED" in (said := save()) and "Your VPN is not there." in said
        beside("the setup, a save, and one without the VPN")
        m.succeed("nmcli -w 90 con up office")
        film("film", 60)
        last_save(1, "the VPN of the desktop", "tor")
        assert all("/film" in restic(n, "ls", "latest") for n in (1, 2))
    with subtest("a VPN and Tor that come by themselves"):
        begun = 0
        start()
        online()
        own, units = (
            "office",
            ["tor"],
        )  # on another Linux the one of before, for everybody and by itself
        if m.execute("test -e /etc/NIXOS")[0] == 0:
            own, units = "wg0", ["tor", "wg-quick-wg0"]
            m.succeed("touch /etc/vpn-on; systemctl start wg-quick-wg0")
        else:
            m.succeed(
                "nmcli con modify office connection.permissions '' connection.autoconnect yes"
            )
            m.succeed("nmcli -w 90 con up office")
        assert way_out() == own
        beside("the normal system before its VPN", vpn=False)
        meter()
        ready_and_click(2, places_gone=False)
        first_page()
        beside("the public lines, the closing and our first page")
        give("tor")  # ours, and it goes through the VPN
        ours("Wi-Fi still sees Tor")
        give("")
        with_words(words)
        assert "tor='yes'" in m.succeed("cat /run/second/my/key")
        m.succeed(
            "/run/second/nft list table inet second; grep 'Bootstrapped 100' /run/second-tor.log"
        )
        assert way_out() == own
        meter()
        typed("clear; echo 'through the VPN' >> letter.txt")
        film("two", 60)
        beside("the session")
        last_save(2, "a VPN that comes by itself", *units)
        assert all("through the VPN" in restic(n, "dump", "latest", "/letter.txt") for n in (1, 2))
        assert all("/two" in restic(n, "ls", "latest") for n in (1, 2))


# every kind of question, each with a name or a number of its own, so the router's list says which it was
KINDS = """web() { curl -sS -m 40 -o /dev/null -w '%{http_code} ' "$@" 2>&1; echo; }
echo "a page by name: $(web -k https://page.example/)"
echo "a page by number: $(web -k https://203.0.113.2/)"
echo "a page over IPv6: $(web -k -6 https://[2001:db8::2]/)"
printf '\\x12\\x34\\x01\\0\\0\\x01\\0\\0\\0\\0\\0\\0\\x06direct\\x07example\\0\\0\\x01\\0\\x01' > /dev/udp/203.0.113.4/53
for a in 203.0.113.2/123 203.0.113.2/443 203.0.113.4/53 192.168.1.1/53 224.0.0.251/5353; do
  (echo $a > /dev/udp/$a) 2>&1 | grep -o 'Oper.*'; done
echo "a ping: $(ping -c 1 -W 9 203.0.113.2 2>&1 | tail -n 2 | tr '\\n' ' ')"
echo "a ping over IPv6: $(ping -c 1 -W 9 2001:db8::2 2>&1 | tail -n 2 | tr '\\n' ' ')"
"""


def tor():
    global KEY
    begun = 0
    STORAGE = "repo[.]example|203[.]0[.]113[.][34][.]"

    def beside(when, services=True):
        """what the router saw beside Tor since the last look. The services of the normal system may be
        among it, when somebody says so"""
        nonlocal begun
        time.sleep(5)
        packets = [x.split("BESIDE ")[1] for x in m.full_console_log if "BESIDE " in x]
        packets, begun = packets[begun:], len(packets)
        kinds = {}
        for x in packets:
            to = re.sub(r"^\S+ (\S+ (In|Out|B|M|P) +)?(ethertype \S+, )?", "", x)
            to = re.sub(r"(> \S+?\.\S*?\.\S*?\.\S*?\.\S*?:|> \S+:)(.*)", r"\1\2", to)[:110]
            kinds[re.sub(r"\d{4,}", "N", to)] = kinds.get(re.sub(r"\d{4,}", "N", to), 0) + 1
        print(
            f"BESIDE TOR, {when}: {len(packets)} packets",
            *(f"{n} x {x}" for x, n in list(kinds.items())[:40]),
            sep="\n    | ",
        )
        ours = "nails[.]run|nailsrun|repo[.]example|githubusercontent|page[.]example|direct[.]example|203[.]0[.]113[.]"
        # the time service (what our test sends there is shorter), and NetworkManager looks if there is
        # internet, on port 80
        normal = "NTPv4, Client, length 48|[.]80: "
        found = [x for x in packets if re.search(ours, x) and not re.search(normal, x)]
        assert services or not found, (when, found)
        return packets

    def kinds(who):
        "alice, or she with sudo, in her own terminal"
        m.succeed("rm -f /tmp/said")
        typed(f"clear; {who} bash /tmp/kinds > /tmp/said 2>&1; mv /tmp/said /tmp/done")
        if who:
            sudo_asks()
        m.wait_until_succeeds("test -e /tmp/done", timeout=600)
        print(f"{who or 'alice'}:", m.succeed("cat /tmp/done; rm /tmp/done"))

    with subtest("the control: the same questions in the normal system"):
        m.succeed(f"cat > /tmp/kinds << 'END'\n{KINDS}END\n")
        login()
        beside("an ordinary day")
        kinds("")
        seen = str(beside("all kinds of questions in the normal system"))
        for x in (
            "page.example",
            "203.0.113.2.443",
            "direct.example",
            ".123:",
            ".53:",
            ".5353:",
            "ICMP echo",
        ):
            assert x in seen, f"the meter does not see {x}"
        typed("exit")
    with subtest("the setup with Tor"):
        before(1)
        ready_and_click(1)
        beside("the public lines and the closing")
        assert "Tor: no" in str((first_page(), window))
        give("tor")
        ours("Wi-Fi still sees Tor")
        m.screenshot("tor")
        give("")
        assert "Tor: yes" in str((first_page(), window))
        m.screenshot("words-with-tor")
        beside("from the closing to the choice", services=False)
        give("new", 0.05)
        # the page comes only when the Tor of the test is not ready yet. A slow computer needs long for both
        for _ in range(9):
            if (
                m.execute(
                    "timeout 120 sh -c 'until systemctl -q is-active multi-user.target; do sleep 1; done'"
                )[0]
                == 0
            ):
                break
            with contextlib.suppress(Exception):
                ours("Tor does not answer here", 5)
                give("")
        print(
            "Tor:",
            m.execute("cat /run/second-tor.log; /run/second/nft list ruleset; resolvectl status")[
                1
            ],
        )
        login()
        m.succeed(f"cat > /tmp/kinds << 'END'\n{KINDS}END\n")
        # the one thing that goes there in the open is Tor itself, from the same place as the tools
        fetched = beside("Tor is fetched, and the login")
        assert not re.search(STORAGE, str(fetched)), fetched
        kinds("")
        beside("all kinds of questions of alice", services=False)
        # what Tor Browser needs to take our Tor, and its door
        m.succeed(
            f"su - {PERSON} -c 'XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user show-environment' | grep -x TOR_PROVIDER=none"
        )
        m.succeed("grep -x TOR_PROVIDER=none /etc/environment")
        m.succeed("curl -skS --socks5-hostname 127.0.0.1:9150 https://page.example/ -o /dev/null")
        beside("the door for Tor Browser", services=False)
        kinds("sudo")
        beside("the same with full rights", services=False)
        typed("clear; sh /run/setup")
        words = new_words_and_places(FIRST, SECOND)
        KEY = key()
        typed(f"clear; echo '{LETTER}' > letter.txt")
        film("one", 20)
        assert save() in ("", "Now your files are saved.")
        beside("the setup and a save", services=False)
        online()  # a service of the normal system
        assert "203.0.113.2.443" in str(beside("a service of the normal system")), (
            "the meter is blind"
        )
        end_of(1)
        beside("THE LAST SAVE and the power-off", services=False)
        assert all(LETTER in restic(n, "dump", "latest", "/letter.txt") for n in (1, 2))
    with subtest("Tor is forgotten, and then a house that blocks it"):
        house = (d / "house.conf").read_text()
        start()
        begun = 0  # the list of the console begins anew
        online()
        ready_and_click(2, places_gone=False)
        our_screen(words)
        ours("You set up these files with Tor")
        m.screenshot("tor-forgotten")
        asked = beside("the public lines, the words, and the question for Tor")
        assert "start.nails.run" in str(asked) and not re.search(STORAGE, str(asked)), asked
        (d / "house.conf").write_text(house + "# no tor\n")
        time.sleep(30)  # it comes back by itself
        give("wifi")
        ours("Choose your Wi-Fi")
        give("1")
        ours("You set up these files with Tor")
        give("")
        for _ in range(2):
            ours("Tor does not answer here", 1800)
            m.screenshot("no-tor")
            asked = beside("a house that blocks Tor")
            assert not re.search(STORAGE, str(asked)), asked
            give("")
        ours("Tor does not answer here", 1800)
        give("no")
        assert "You last saved on" in ours("You last saved on|open nothing|did not work", 1800)
        assert re.search(STORAGE, str(beside("without Tor, alice chose it")))
        give("")
        m.wait_for_unit("multi-user.target", timeout=900)
        login()
        assert home("cat letter.txt") == LETTER + "\n"
        m.succeed(f"cat > /tmp/kinds << 'END'\n{KINDS}END\n")
        kinds("")
        assert "203.0.113.2.443" in str(beside("a session without Tor"))
        typed("clear; echo 'without Tor' >> letter.txt")
        end_of(2)
        (d / "house.conf").write_text(house)
        assert "without Tor" in restic(1, "dump", "latest", "/letter.txt")
    with subtest("Tor is forgotten, and Enter is enough"):
        start()
        begun = 0
        online()
        ready_and_click(3, places_gone=False)
        our_screen(words)
        ours("You set up these files with Tor")
        give("")
        while "does not answer" in ours(
            "Tor does not answer here|You last saved on|open nothing|did not work", 1800
        ):
            give("")
        give("")
        m.wait_for_unit("multi-user.target", timeout=900)
        login()
        assert "without Tor" in home("cat letter.txt")
        typed("clear; echo 'with Tor again' >> letter.txt")
        end_of(3)
        asked = beside("the whole session")
        assert not re.search(STORAGE, str(asked)), asked
        assert "with Tor again" in restic(1, "dump", "latest", "/letter.txt")


def read(picture):
    """the words on a picture and their places, line by line. Each look finds what the others miss. All at once,
    because the question of KDE is only there for 30 seconds"""

    def look(how):
        command = [
            f"{EYES[0]}/magick",
            picture,
            "-colorspace",
            "gray",
            "-resize",
            "300%",
            *how.split(),
            "png:-",
        ]
        shown = subprocess.run(command, check=True, capture_output=True, env=alone).stdout
        command = [f"{EYES[1]}/tesseract", "-", "-", "--psm", "11", "tsv"]
        said = subprocess.run(command, input=shown, check=True, capture_output=True, env=alone)
        words = [
            x
            for x in (x.split("\t") for x in said.stdout.decode().split("\n")[1:])
            if len(x) > 11 and x[11].strip()
        ]
        return " ".join(x[11] for x in words), words

    alone = {"OMP_THREAD_LIMIT": "1"}  # one processor for each, the laptop needs some too
    with ThreadPoolExecutor() as pool:
        return [
            *pool.map(
                look, ("", "-lat 90x90+4%", "-negate -lat 90x90+4%", "-negate -threshold 50%")
            )
        ]


def see(text, limit=900, above=0):
    "waits until somebody can read this on the screen under this place, and gives every place (y, x) of it"
    global seen_so_far
    seen_so_far += 1
    picture, end = f"{m.out_dir}/eyes-{seen_so_far:02}.png", time.time() + limit
    while time.time() < end:
        m.send_monitor_command(f"screendump {d}/seen")
        subprocess.run([f"{EYES[0]}/magick", d / "seen", d / "seen.png"], check=True)
        found, lines = [], read(d / "seen.png")
        # a desktop that waits gets dark, and then the last picture with words tells more
        if any(line for line, _ in lines) or not os.path.exists(picture):
            shutil.copy(d / "seen.png", picture)
        for line, words in lines:
            for x in re.finditer(text, line):
                left, top, wide, high = map(int, words[line[: x.start()].count(" ")][6:10])
                found.append(((top + high // 2) // 3, (left + wide // 2) // 3, x[0]))
        if found := sorted(x for x in found if x[0] > above):
            print(f"SEEN on {picture}:", found)
            return found
        time.sleep(3)
    raise Exception(f"nobody can read '{text}' on {picture}, only", lines[0][0])


def point(x, y):
    "the mouse goes to this point of 1280 x 800"
    places = [("x", x * 32767 // 1280), ("y", y * 32767 // 800)]
    m.qmp_client.send(
        "input-send-event",
        {"events": [{"type": "abs", "data": {"axis": a, "value": v}} for a, v in places]},
    )
    time.sleep(0.3)


def at(x, y):
    "and clicks there"
    point(x, y)
    for down in True, False:
        m.qmp_client.send(
            "input-send-event",
            {"events": [{"type": "btn", "data": {"button": "left", "down": down}}]},
        )
        time.sleep(0.3)


def press(text, above=0, beside=0, limit=900):
    "a click on these words, where they stand nearest under this place"
    y, x, _ = min(see(text, limit, above), key=lambda x: x[0] - above + abs(x[1] - beside))
    at(x, y)


def write(text, delay=0.05):
    m.send_chars(text + "\n", delay)


def let_go():
    """the keyboard of the emulator drops what a busy Linux does not take in time. When that is the end of a
    key, the desktop types this key for ever. A key that is up already stays so"""
    for key in range(1, 256):
        up = {"down": False, "key": {"type": "number", "data": key}}
        m.qmp_client.send("input-send-event", {"events": [{"type": "key", "data": up}]})
        time.sleep(0.02)


def insist(do):
    "a slow desktop loses keys and takes some of them twice, so all of it once more until it worked"
    for _ in range(9):
        try:
            return do()
        except Exception as e:
            print("ONCE MORE:", e)
            let_go()
            point(1279, 400)  # or it stands on the words that somebody wants to read
    return do()


def reply(question, text):
    "another window can have the keyboard, so people click on the question first"
    press(question, limit=60)
    write(text)


def go_on(do, then, limit=60):
    "does this until the next page is there. A lost letter in the five words leads back to the first one"

    def once():
        try:
            see(then, 5)
        except Exception:
            do()
            see(then, limit)

    insist(once)


def log_in():
    "the login of the desktop, as it is after a start"

    def name_and_password():
        press("(?i)alice")
        time.sleep(3)  # until there is a field for the password
        write("normal")
        m.succeed(
            f"timeout 60 sh -c 'until pgrep -u {PERSON} -x \"gnome-shell|plasmashell\"; do sleep 1; done'"
        )
        # the login has a clock too. Gnome takes no key with the sign any more when one came while it began
        time.sleep(20)

    insist(name_and_password)


def terminal():
    "the key with the sign, a word and Enter, in every desktop"

    def search():
        for key in "esc", "esc", "meta_l":
            m.send_key(key)
            time.sleep(1)
        try:
            see("(?i)search|All *Applications", 60)
        except Exception:
            at(28, 15)  # "Activities" of Gnome
            see("(?i)search|All *Applications", 60)
        m.send_chars("terminal", 0.3)
        see("Konsole|Terminal", 60)
        m.send_key("ret")
        # the click gives it the keyboard, and that can take a while
        press(r"alice@laptop|bash-\d", limit=60)
        write("echo keys-$((6 * 7))")
        try:
            see("keys-42", 60)
        except Exception:
            let_go()
            m.send_key("ctrl-c")  # a terminal full of "*" has no prompt for the next look
            raise

    see(r"\d:\d\d")  # the clock of the desktop. KDE has no picture for minutes on a slow computer
    insist(search)


def yes(limit=900):
    """the desktop asks with a clock that runs, and a click under it says yes. The same words can stand in
    the terminal behind it"""
    y, x, _ = see(r"(down|automatically) *in *\d+", limit)[-1]
    press(r"Shut *Down *Now|Power *[Oo][Ff]+", y, x, 60)
    m.connected = False


def menu():
    "'Power off' in the menu of the desktop"

    def choose():
        if m.execute("pgrep -x plasmashell")[0] == 0:
            at(25, 778)
            press("Shut *Down", limit=60)
        else:
            at(1240, 16)
            see("Dark *Style|Do *Not|Power *Mode|Balanced", 60)
            at(1236, 76)
            press("Power *[Oo][Ff]+", see("Restart", 60)[-1][0], limit=60)
        yes(60)

    insist(choose)


def public_lines(session):
    write("clear; sudo -i")
    see("assword")
    write("normal")
    see("root@laptop")
    write("sh")
    # a quick laptop asks before somebody has read a line
    insist(lambda: (write(LINE), see(r"Looking *for|Ready[.]|(down|automatically) *in *\d+", 60)))
    try:
        yes(200)
    except Exception:
        # KDE takes its question away when that is not ready after three seconds. Then the guide says "Power off"
        if os.access("/dev/kvm", os.W_OK):
            raise
        menu()
    closed(session)
    see("Type *your *five *words")  # it is not enough that the program runs, the screen can be dark
    ours("Type your five words")


def saved_and_off(session):
    # a moment for the click. The Enter that comes next would be "Cancel" in the question of Gnome
    end_of(session, lambda: time.sleep(3), switch=menu)
    last = sorted(m.out_dir.glob(f"end{session}-*.png"), reverse=True)
    assert any("Saved" in line for x in last for line, _ in read(x)), (
        "nobody could read that it is saved"
    )


def desktop():
    global marks
    # snapd on Ubuntu writes every name in the certificate of this test into the log
    marks = [x for x in marks if x not in ("nails.run", "nailsrun.uber.space", "ab12cd34")]
    with subtest("the first session, by the screen and the mouse"):
        terminal()
        public_lines(1)
        click(828, 888) if picture() else give("new")
        log_in()
        # the setup comes by itself and has the keyboard
        words = [x[2] for x in see("[a-z]+(-[a-z]+){4}")]
        words = max(words, key=words.count)  # one look can take a letter for another
        SECRETS.append(words.encode())
        marks.append(words)

        def both_steps():
            go_on(lambda: reply(words, ""), "Your *five *words:")
            reply("Your *five *words:", words)

        go_on(both_steps, "The *address:")
        go_on(lambda: reply("The *address:", f"rest:{FIRST}/"), "Done[.]", 280)
        press("Done[.]")
        key()
        write(f"clear; echo '{LETTER}' > letter.txt; cat letter.txt")
        see("violet *teapot")
        saved_and_off(1)
    with subtest("the second session"):
        start()
        log_in()
        online()
        terminal()
        public_lines(2)
        give(words)
        see("You *last *saved *on")
        click(600, 740) if picture() else give("")
        log_in()
        see(r"\d:\d\d")
        said = " ".join(line for line, _ in read(d / "seen.png"))
        assert not re.search("Welcome *to|Take *Tour", said), ("alice was welcomed before", said)
        # KDE opens once more what was open at the end. Nobody stops it, it is only written down here
        print("RUNS BY ITSELF:", m.succeed(f"ps -u {PERSON} -o comm= | sort | uniq -c").split("\n"))
        terminal()
        write("clear; cat letter.txt")
        see("violet *teapot")
        saved_and_off(2)


if STORY == "desktop":
    seen_so_far = 0

    def typed(text, delay=0.05):
        "the welcome of Ubuntu can take the keyboard away from a terminal, but not every question is in one"
        with contextlib.suppress(Exception):
            press(r"alice@laptop|bash-\d", limit=2)
        write(text, delay)

    login = lambda: (log_in(), terminal())  # noqa: E731
with subtest("an ordinary day before"):
    ordinary_day()
{
    "zsh": zsh,
    "fish": fish,
    "change": change,
    "nothing": nothing,
    "gone": gone,
    "vpn": vpn,
    "tor": tor,
    "desktop": desktop,
}[STORY]()
with subtest("an ordinary day afterwards"):
    last_day()
print(f"RESULT the story {STORY} passed, with {memory} MB of memory")
