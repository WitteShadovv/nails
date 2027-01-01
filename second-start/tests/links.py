"""Tests of links/index.php, see links.nix. Two hosts on 127.0.0.1 run it, each in a folder of its own,
and the program's own functions ask them. Every name and text is made up.
  links.py SOURCE [NAME...]     SOURCE is the folder second-start"""

import concurrent.futures
import http.client
import http.server
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import traceback

SOURCE = pathlib.Path(sys.argv[1])
SERVICE = (SOURCE / "links/index.php").read_text()
T = pathlib.Path(tempfile.mkdtemp())
RUNNING = []
PLACES = " ".join(
    f"https://{login}@{host}.example"
    for login, host in (("ab12cd34:made-up-1", "one"), ("ef56gh78:made-up-2", "two"))
)


class Host:
    "a web host. The list lies beside its folder html. links is the folder of the service"

    def __init__(self, name, links="links"):
        self.folder, self.list, self.links = T / name, T / name / f".ht{links}", links
        shutil.rmtree(self.folder, ignore_errors=True)
        (self.folder / "html" / links).mkdir(parents=True)
        for file in "abc":
            (self.folder / "html" / file).write_text(f"the file {file}")
        self.put_up(SERVICE)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.start()

    def put_up(self, service):
        (self.folder / "html" / self.links / "index.php").write_text(service)

    def start(self):
        # it would show and write down every fault if the service let it. Opcache sees a new file late
        more = f"-d display_errors=1 -d log_errors=1 -d error_log={self.folder}/log -d opcache.enable=0"
        self.run = subprocess.Popen(
            ["php", *more.split(), "-S", f"127.0.0.1:{self.port}", "-t", self.folder / "html"],
            env={**os.environ, "PHP_CLI_SERVER_WORKERS": "8"},
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        RUNNING.append(self)
        for _ in range(100):
            time.sleep(0.05)
            with socket.socket() as line:
                if not line.connect_ex(("127.0.0.1", self.port)):
                    return
        raise TimeoutError("php does not start")

    def stop(self):
        RUNNING.remove(self)
        os.killpg(self.run.pid, signal.SIGKILL)
        self.run.wait()

    def ask(self, body=None, way="POST", path=None, **more):
        line = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        line.request(way, path or f"/{self.links}/", body, more)
        answer = line.getresponse()
        return answer.status, answer.read().decode(errors="replace")

    def put(self, name, text):
        "it takes one new name a second, so this asks again until it has one"
        for _ in range(30):
            code, there = self.ask(name + text)
            if there or code != 200:
                break
            time.sleep(0.2)
        return code, there

    def all(self, file=None):
        "every name in the list and its text"
        with sqlite3.connect(self.folder / (file or self.list)) as here:
            return dict(here.execute("SELECT * FROM links"))


class Page(http.server.BaseHTTPRequestHandler):
    "the page of somebody else at the address of a service. Without one it gives our text and more behind it"

    code, page = 200, None

    def log_message(self, *_):
        pass

    def do_POST(self):
        asked = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(self.code)
        self.end_headers()
        self.wfile.write(self.page or asked[28:] + b"more")


def new():
    return secrets.token_hex(14), secrets.token_hex(138)


def program(*hosts, name, lock="made-up", run="find_places"):
    "gives how it ended, the places, if a link was changed, and what did not answer or take the link"
    links = " ".join(f"http://127.0.0.1:{x.port}/{x.links}/" for x in hosts)
    told = 'echo "$?|$places|$changed|$no_answer|$missing"'
    script = f'bare() {{ false; }}; . {SOURCE}/second/words.sh; LINKS="{links}" name={name} lock={lock}; {run}; {told}'
    done = subprocess.run(
        ["busybox", "sh", "-c", script], capture_output=True, text=True, check=True
    )
    assert not done.stderr, done.stderr
    return done.stdout.strip().split("|")


def test_program():
    "the program finds what it put there, and tells apart what the person has to know"
    one, two = Host("one"), Host("two", "links2")
    for host in one, two:
        host.put(*new())
    time.sleep(1)
    name, put = new()[0], f'locked "{PLACES}"; put_links'
    assert program(one, two, name=name) == ["1", "", "", "", ""], "nothing known"
    for _ in range(2):
        assert program(one, two, name=name, run=put) == ["0", "", "", "", ""], "twice is good too"
    assert program(one, two, name=name) == ["0", PLACES, "", "", ""]
    assert {len(x) for x in one.all().values()} == {276}, (
        "one place or two, the text is always as long"
    )
    new_ones = PLACES.replace("two.example", "x" * 200 + ".example")
    more = f'find_places; locked "{new_ones}"; put_links'
    assert program(one, two, name=name, run=more)[0] == "0", (
        "three pieces, although it takes one name a second"
    )
    assert (
        program(one, two, name=name)[:2] == ["0", new_ones]
        and len(one.all()) == len(two.all()) == 5
    )
    assert len({x[:40] for x in one.all().values()}) == 5, (
        "the same address, never locked with the same signs"
    )
    third = program(name=name, run='hash "$name++ links2/" 28')[0].split()[0]
    with sqlite3.connect(two.list) as there:  # this one never got the last piece
        assert there.execute("DELETE FROM links WHERE name = ?", [third]).rowcount == 1
    assert program(two, name=name)[:2] == ["0", PLACES], "a half line does not count"
    assert program(two, one, name=name)[:2] == ["0", new_ones], "the longer one counts"
    name = new()[0]
    time.sleep(1)
    assert program(one, two, name=name, run=put)[0] == "0"
    code, _, changed, *_ = program(one, two, name=name, lock="other")
    assert (code, changed) == ("1", "1"), "somebody else's text under our name"
    code, *_, missing = program(one, two, name=name, lock="other", run=put)
    assert code == "1" and str(one.port) in missing and str(two.port) in missing
    assert program(one, two, name=name)[:2] == ["0", PLACES], "and ours is still there"
    one.list.write_text("no list" * 999)
    code, places, _, silent, _ = program(one, two, name=name)
    assert (code, places) == ("0", PLACES) and str(one.port) in silent
    two.stop()
    assert program(one, two, name=name)[0] == "2", (
        "a broken service does not say that words are wrong"
    )
    one.stop()
    assert program(one, two, name=name)[0] == "2"


def test_dishonest():
    "who runs one service can't put anything under the names that the same person has at the other"
    one, two = Host("one"), Host("two", "links2")
    name, put = new()[0], f'locked "{PLACES}"; put_links'
    two.put(*new())
    while program(one, name=name, run=put)[0] != "0":
        time.sleep(0.2)
    for known in one.all():
        assert len(two.put(known, new()[1])[1]) == 276
    time.sleep(1.1)
    assert program(one, two, name=name, run=put)[0] == "0"
    assert program(two, name=name)[:2] == ["0", PLACES]
    real = re.search("LINKS='(.*)'", (SOURCE / "addresses.sh").read_text())[1].split()
    folders = {re.fullmatch("https://[^/]+/([^/]+)/", x)[1] for x in real}
    assert len(folders) == len(real) == 2, "that is so because their folders have two names"


def test_other_page():
    "a page of somebody else is no answer, so nobody reads that the words are wrong"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.port, server.links, name = server.server_port, "links", new()[0]
    for Page.code, Page.page in (
        (200, b"<h1>closed</h1>"),
        (301, b"moved"),
        (200, b"x" * 9999),
        (404, b"no"),
    ):
        assert program(server, name=name)[0] == "2", Page.page[:20]
    Page.code, Page.page = 200, None
    code, *_, missing = program(server, name=name, run=f'locked "{PLACES}"; put_links')
    assert code == "1" and missing, "find_places does not take this either"
    server.shutdown()


def test_copy():
    "the two commands of the makers' README, while names come in. The list opens at another address too"
    commands = re.findall(
        "^(?:umask 077.*|php -r .*ATTACH.*)$", (SOURCE / "maker/README.md").read_text(), re.M
    )
    copy, put_back = commands
    old, name, put = Host("old"), new()[0], f'locked "{PLACES}"; put_links'
    while program(old, name=name, run=put)[0] != "0":
        time.sleep(0.2)
    before, end = old.all(), time.time() + 4

    def flood(_):
        while time.time() < end:
            assert old.ask("".join(new()))[0] == 200

    with concurrent.futures.ThreadPoolExecutor(4) as many:
        flood = many.map(flood, range(4))
        time.sleep(1.5)
        for _ in range(2):  # last week's copy lies there
            subprocess.run(copy, shell=True, check=True, cwd=old.folder)
        list(flood)
    assert (old.folder / ".htcopy").stat().st_mode & 0o777 == 0o600
    assert before.items() <= old.all(".htcopy").items() <= old.all().items()
    there, (late, text) = Host("there"), new()
    there.put(late, text)
    shutil.copy(old.folder / ".htcopy", there.folder)
    subprocess.run(put_back, shell=True, check=True, cwd=there.folder)
    assert there.all() == {**old.all(".htcopy"), late: text}
    assert program(there, name=name)[:2] == ["0", PLACES]


def test_form():
    "it takes nothing but 28 or 304 signs of the right kind"
    host, (name, text) = Host("one"), new()
    assert host.put(name, text) == (200, text)
    other, more = new()
    wrong = ["", name[:-1], name + "0", name.upper().replace("0", "A"), name + "\n", " " + name]
    wrong += [other + more[:-1], other + more + "0", other + more + "\n", other + more[:-1] + "g"]
    wrong += [f"name={name}", "0" * 20_000_000]
    time.sleep(1.1)
    for x in wrong:
        assert host.ask(x) == (400, ""), x[:400]
    for way in "GET", "HEAD", "DELETE":
        assert host.ask(way=way) == (400, "") == host.ask(way=way, path=f"/links/?{name}"), way
    assert host.ask(name) == (200, text) and host.ask(other) == (200, "")


def test_first_one_stays():
    "nobody can write over a text, not when many come at once and not later"
    host, (name, _) = Host("one"), new()
    host.put(*new())
    time.sleep(1.1)
    with concurrent.futures.ThreadPoolExecutor(30) as many:
        answers = {*many.map(lambda _: host.put(name, new()[1]), range(200))}
    assert len(answers) == 1 and len(min(answers)[1]) == 276
    for _ in range(3):
        time.sleep(1.1)  # now it would take a new name
        assert host.put(name, new()[1]) in answers
    with sqlite3.connect(host.list) as list_of_names:
        count = list_of_names.execute(
            "SELECT count(*) FROM links WHERE name = ?", [name]
        ).fetchone()
    assert count == (1,), "and nobody can fill the list with one name"


def test_flood():
    "who sends new names without an end gets about one a second in, and the old ones answer meanwhile"
    host, (name, text) = Host("one"), new()
    host.put(name, text)
    end, taken, slowest = time.time() + 5, [], 0

    def flood(_):
        while time.time() < end:
            taken.append(bool(host.ask("".join(new()))[1]))

    with concurrent.futures.ThreadPoolExecutor(20) as many:
        many.map(flood, range(20))
        while time.time() < end:
            begin = time.time()
            assert host.ask(name) == (200, text)
            slowest = max(slowest, time.time() - begin)
    print(f"  {len(taken)} tries in 5 s, {sum(taken)} taken, the slowest answer {slowest:.2f} s")
    assert 3 <= sum(taken) < 40 and len(taken) > 200 and slowest < 5


def test_full():
    "a full list takes no new name, gives the old ones, and goes on when it may be bigger"
    host, there = Host("one"), []
    assert SERVICE.count("= 1000000'") == 1
    host.put_up(SERVICE.replace("= 1000000'", "= 4'"))
    while (last := new()) and host.put(*last)[0] == 200:
        there.append(last)
    assert len(there) > 9 and host.put(*last) == (500, ""), len(there)
    assert all(host.ask(name) == (200, text) for name, text in there)
    host.put_up(SERVICE)
    assert host.put(*last) == (200, last[1])


def test_keeps_nothing_else():
    "no address, no name of a browser, no log, and nobody else on the host can read the list"
    host, (name, text) = Host("one"), new()
    host.put(name, text)
    host.ask(name, **{"User-Agent": "made-up-browser", "X-Forwarded-For": "192.0.2.7"})
    html = {"html/a", "html/b", "html/c", "html/links/index.php"}
    files = lambda: {str(x.relative_to(host.folder)) for x in host.folder.rglob("*") if x.is_file()}  # noqa: E731
    assert files() == {".htlinks", *html}
    data = host.list.read_bytes()
    assert name.encode() in data and host.list.stat().st_mode & 0o777 == 0o600
    assert not any(x in data for x in (b"made-up", b"192.0.2.7", b"127.0.0.1"))
    host.list.write_text("no list" * 999)
    assert host.ask(name) == (500, "") and files() == {".htlinks", *html}, "a fault says nothing"


def test_other_files():
    "a, b and c beside it are given out as always, and the list at no address"
    host = Host("one")
    host.put(*new())
    for file in "abc":
        assert host.ask(way="GET", path=f"/{file}") == (200, f"the file {file}")
    for path in (
        "/.htlinks",
        "/links/.htlinks",
        "/../.htlinks",
        "/links/../../.htlinks",
        "/%2e%2e/.htlinks",
    ):
        assert "SQLite" not in host.ask(way="GET", path=path)[1], path


if __name__ == "__main__":
    tests = {k[5:]: v for k, v in globals().items() if k.startswith("test_")}
    if wrong := [x for x in sys.argv[2:] if x not in tests]:
        sys.exit(f"no test has the name {', '.join(wrong)}, so nothing ran")
    failed = []
    for name in sys.argv[2:] or tests:
        begin = time.time()
        try:
            tests[name]()
            result = "ok"
        except Exception as error:
            line = traceback.extract_tb(error.__traceback__)[1]
            result = f"FAILED: line {line.lineno}, {type(error).__name__} {str(error)[:900]}"
            failed.append(name)
        while RUNNING:
            RUNNING[0].stop()
        print(f"{name}: {result} ({time.time() - begin:.0f} s)", flush=True)
    shutil.rmtree(T)
    sys.exit(f"failed: {failed}" if failed else print("all passed"))
