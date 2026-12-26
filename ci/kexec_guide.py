"""What docs/kexec-install.md promises and shows, tried on the decoy of a clone
cell (``ci/kexec_distro.py``). The commands are read out of the guide, so that
the test and the guide cannot drift apart.

- :func:`unchanged` (cells marked ``unchanged``): the guide's ``check`` changes
  no file of the decoy or of the volume and no sector around either file system
  (``ci/kexec_person.py`` compares them).
- :func:`keyring` (``keyring``): a volume opened with its key in the kernel's
  keyring. ``activate`` refuses it without a terminal. On one it asks for the
  passphrase, and only then looks at the volume's header. The cell enters from
  such a volume.
- :func:`update` (``update``): the guide's commands that put a new release into
  a copy, cut after each one and in the middle of each file. ``check`` may never
  call a copy ready whose programs are of two releases. The cell enters the
  updated copy.

A person's commands run on a terminal of the decoy's ordinary account, which
types its password to sudo.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import textwrap
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ci import kexec_decoy, kexec_person

if TYPE_CHECKING:
    import subprocess

    from ci.kexec_distro import VM

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "kexec-install.md"
MNT = kexec_decoy.MNT
USER = "op"
PERSON = "/run/cell-person.py"
#: Where each command stands in the guide.
CHECK_AT = "\n### Check before you install\n"
OPEN_AT = "\n#### By hand\n"
UPDATE_AT = "\n  - For a clone no command does it yet"
#: What each asks for.
SUDO = f"password for {USER}:"
PASSPHRASE = "Enter passphrase for"
QUESTION = "Type yes to go on:"

#: The last line of a report with nothing to fix.
READY = re.compile(r"^Ready: ", re.M)


class GuideError(Exception):
    """The guide does not hold a command where the test reads it."""


def block(page: str, after: str) -> list[str]:
    """The lines of the first command block of ``page`` below the text
    ``after``, which must be there once."""
    parts = page.split(after)
    if len(parts) != 2:
        raise GuideError(f"the guide has {after.strip()!r} {len(parts) - 1} times")
    found = re.search(r"^( *)```bash\n(.*?)^\1```$", parts[1], re.M | re.S)
    lines = textwrap.dedent(found[2]).splitlines() if found else []
    if not lines:
        raise GuideError(f"the guide has no commands below {after.strip()!r}")
    return lines


def check_call(page: str) -> list[str]:
    """The guide's call of ``check``, word by word."""
    lines = block(page, CHECK_AT)
    if len(lines) != 1 or not lines[0].endswith("/nails check"):
        raise GuideError(f"not the one call of check: {lines}")
    return shlex.split(lines[0])


def open_call(page: str, disk: str) -> list[str]:
    """The guide's command that opens a volume and leaves its key in the
    kernel's keyring, for ``disk``."""
    lines = [line for line in block(page, OPEN_AT) if "cryptsetup open" in line]
    if len(lines) != 1 or "/dev/sdX2" not in lines[0] or "keyring" in lines[0]:
        raise GuideError(f"not the one line that opens the new volume: {lines}")
    return shlex.split(lines[0].replace("/dev/sdX2", disk))


def update_commands(page: str) -> list[str]:
    """The guide's commands that update a copied system, one a line, from the
    first, which goes to the volume, to the last, which leaves it."""
    lines = block(page, UPDATE_AT)
    if lines[0] != f"cd {MNT}" or lines[-1] != "cd /" or len(lines) < 4:
        raise GuideError(f"not the commands of an update: {lines}")
    if odd := [x for x in lines[1:-1] if not re.match(r"sudo \w", x) or x[-1] == "\\"]:
        raise GuideError(f"not one command a line: {odd}")
    return lines


# --- a person at the decoy ----------------------------------------------------


def person(vm: VM) -> None:
    """Put ``ci/kexec_person.py`` into the decoy's RAM."""
    source = Path(__file__).with_name("kexec_person.py").read_text(encoding="utf-8")
    vm.must(f"cat > {PERSON}", stdin=source)


def request(call: list[str], password: str, **answers: str) -> dict[str, Any]:
    """What ``ci/kexec_person.py`` takes to run ``call``: ``passphrase`` and
    ``question`` are the answers to :data:`PASSPHRASE` and :data:`QUESTION`."""
    prompts = {SUDO: password}
    if "passphrase" in answers:
        prompts[PASSPHRASE] = answers["passphrase"]
    if "question" in answers:
        prompts[QUESTION] = answers["question"]
    return {"call": call, "user": USER, "answers": prompts}


def typed(
    vm: VM, call: list[str], password: str, timeout: int = 900, **answers: str
) -> subprocess.CompletedProcess[str]:
    """Run ``call`` on a terminal of the ordinary account."""
    ask = json.dumps(request(call, password, **answers))
    return vm.ssh(f"python3 -I -S {PERSON} type 2>&1", timeout, stdin=ask)


# --- check changes nothing ----------------------------------------------------

#: The files of the volume that starting the program from there reads: the link
#: the guide's path goes over and the program. The kernel dates both.
STARTED = ("/nails", "/usr/local/sbin/nails")
#: How each window of the comparison is named in a finding.
PLACES = ("decoy", "volume")


def planted_wrong(found: Mapping[str, Any]) -> list[str]:
    """What the comparison missed of the changes made for it to see."""
    wrong = []
    for place in PLACES:
        files = found["files"][place]
        for name, field in kexec_person.PLANTS.items():
            if field not in files.get(f"{kexec_person.PLANTED}/{name}", []):
                wrong.append(f"the comparison is blind: {place} file, {name}")
        if not found["sectors"][place]:
            wrong.append(f"the comparison is blind: sectors around the {place}")
    return wrong


def told(changes: Mapping[str, list[str]]) -> str:
    """The first of ``changes`` in words."""
    shown = [f"{path} ({', '.join(what)})" for path, what in changes.items()]
    more = f" and {len(shown) - 20} more" if len(shown) > 20 else ""
    return ", ".join(shown[:20]) + more


def unchanged_wrong(found: Mapping[str, Any]) -> list[str]:
    """What :func:`compare <ci.kexec_person.compare>`'s windows are wrong about:
    each planted change must show, the control may only read, and ``check`` may
    read no more than the control, change nothing and find all well."""
    wrong = planted_wrong(found["planted"])
    control, call = found["control"], found["call"]
    if control["said"][0] != 0:
        wrong.append(f"the control failed: {control['said']}")
    status, said = call["said"]
    if status != 0 or not READY.search(said):
        wrong.append(f"check ended {status} and was not whole: {said.strip()}")
    for place in PLACES:
        noise = {p: w for p, w in control["files"][place].items() if w != ["read"]}
        if noise or control["sectors"][place]:
            wrong.append(f"the {place} was not at rest: {told(noise) or 'sectors'}")
        usual = set(control["files"][place])
        usual |= set(STARTED) if place == "volume" else set()
        own = {
            path: what
            for path, what in call["files"][place].items()
            if what != ["read"] or path not in usual
        }
        if own:
            wrong.append(f"check changed {len(own)} files of the {place}: {told(own)}")
        if call["sectors"][place]:
            wrong.append(f"check changed sectors around the {place}'s file system")
    return wrong


def unchanged(vm: VM, password: str, work: Path) -> list[str]:
    """Compare the decoy and the volume around the guide's ``check``."""
    call = check_call(GUIDE.read_text(encoding="utf-8"))
    person(vm)
    to = "/run/cell-compare.json"
    ask = request(call, password) | {"control": ["sudo", "true"]}
    vm.must(
        f"python3 -I -S {PERSON} compare",
        1800,
        stdin=json.dumps(ask | {"volume": MNT, "to": to}),
    )
    text = vm.must(f"cat {to}")
    (work / "unchanged.json").write_text(text)
    return unchanged_wrong(json.loads(text))


# --- the key in the kernel's keyring --------------------------------------------

#: The first letter of the key in the mapping's table: ``:`` for a key that is
#: in the keyring, else a digit of the key.
KEY = "dmsetup table --showkeys data | awk '{ print substr($5, 1, 1) }'"
SETTINGS = f"{MNT}/etc/nails/kexec.conf"
ACCEPT = "accept-visible-header"


def header_wrong(said: str, status: int, key: str) -> list[str]:
    """What ``activate`` gets wrong on a terminal with a volume that shows its
    header and has its key in the keyring: it must refresh the mapping, for
    which it asks for the passphrase, and only then refuse the header."""
    wrong = []
    asked, refused = said.find(PASSPHRASE), said.find("(visible-header)")
    if asked < 0:
        wrong.append("activate did not ask for the passphrase")
    if refused < 0 or refused < asked:
        wrong.append("activate did not refuse the header after the refresh")
    if status == 0 or QUESTION in said:
        wrong.append(f"activate went on with a visible header, status {status}")
    if key.strip() in ("", ":"):
        wrong.append(f"the key is still in the keyring: {key.strip()!r}")
    return [f"{one}: {said.strip()}" for one in wrong]


def in_keyring(vm: VM, disk: str, password: str, passphrase: str) -> None:
    """Close the volume and open it by the guide's line that leaves the key in
    the kernel's keyring."""
    vm.must(f"set -e; sync; umount {MNT}; cryptsetup close data")
    call = open_call(GUIDE.read_text(encoding="utf-8"), disk)
    done = typed(vm, call, password, passphrase=passphrase)
    print(" ".join(call), done.stdout, flush=True)
    vm.must(f'set -e; mount /dev/mapper/data {MNT}; test "$({KEY})" = :')


def keyring(vm: VM, disk: str, password: str, passphrase: str, work: Path) -> list[str]:
    """The refusals of a volume with its key in the keyring. The volume ends
    open with the key there, for the entry."""
    call = ["sudo", f"{MNT}/nails", "activate"]
    person(vm)
    vm.must(
        f"cryptsetup luksAddKey --key-file /root/key {disk} /dev/stdin",
        stdin=passphrase,
    )
    in_keyring(vm, disk, password, passphrase)
    wrong = []
    checked = kexec_decoy.program(vm, MNT, "check")
    named = kexec_decoy.report(checked).get("crypt-keyring", [])
    if [line.mark for line in named] != ["refused"]:
        wrong.append(f"check does not name the key in the keyring: {checked}")
    # The entry fails without the refresh: nobody is there to be asked.
    piped = vm.ssh(
        f"echo yes | systemd-run --scope --quiet {MNT}/nails activate 2>&1", 600
    )
    if piped.returncode == 0 or "(crypt-keyring)" not in piped.stdout:
        wrong.append(f"activate without a terminal: {piped.returncode} {piped.stdout}")
    vm.must(f"set -e; cp {SETTINGS} /run/cell-settings; sed -i /{ACCEPT}/d {SETTINGS}")
    done = typed(vm, call, password, passphrase=passphrase, question="no")
    (work / "keyring.log").write_text(piped.stdout + done.stdout)
    print(done.stdout, flush=True)
    wrong += header_wrong(done.stdout, done.returncode, vm.must(KEY))
    vm.must(f"cat /run/cell-settings > {SETTINGS}")
    in_keyring(vm, disk, password, passphrase)
    return wrong


def keyring_entry(vm: VM, password: str, passphrase: str) -> str:
    """The command that enters from there on a terminal."""
    call = ["sudo", f"{MNT}/nails", "activate"]
    ask = request(call, password, passphrase=passphrase, question="yes")
    vm.must("cat > /run/cell-enter.json", stdin=json.dumps(ask))
    return f"python3 -I -S {PERSON} type < /run/cell-enter.json"


# --- the update of a copy -------------------------------------------------------

#: Each place of a program in a copy, by the program it is.
PLACED = {
    "usr/local/sbin/nails": "nails",
    "usr/local/sbin/nails-init": "nails-init",
    "usr/lib/systemd/system-shutdown/nails-power-off": "nails-init",
}
#: The place ``check`` itself runs from.
PROGRAM = "usr/local/sbin/nails"
#: What a whole program says of a copy that mixes two releases.
MIXED = re.compile(r"^refused +(?:kernel-hook|init-version): ", re.M)
#: The program's name in an earlier preview.
LEFT = "usr/local/sbin/nails-kexec"
#: The release both programs hold for each other (nails-fence's INIT_MARKER).
MARKER = re.compile(rb"(?<=\0nails-init )[0-9][^ \0]*(?= nails\.conf )")


def older(program: bytes) -> bytes:
    """``program`` as another release: the same but for the release it names."""
    changed, count = MARKER.subn(lambda x: re.sub(rb"[0-9]", b"9", x[0]), program)
    if not count or changed == program:
        raise GuideError("the program names no release")
    return changed


def state_of(
    held: Mapping[str, str], old: Mapping[str, str], new: Mapping[str, str]
) -> str:
    """``old`` or ``new`` when every program of the copy is that release's by its
    checksum, else ``mixed``."""
    for name, release in (("old", old), ("new", new)):
        if all(held.get(at) == release[program] for at, program in PLACED.items()):
            return name
    return "mixed"


def cut_wrong(where: str, state: str, said: str, runs: bool = True) -> list[str]:
    """What ``check`` gets wrong about a copy in ``state``: one whose programs
    are not all of one release is not ready, and any other is. Where the program
    itself is whole (``runs``) it says why not."""
    ready = bool(READY.search(said))
    if not ready and state == "mixed" and runs and not MIXED.search(said):
        return [
            f"check does not say that two releases are mixed {where}: {said.strip()}"
        ]
    if ready and state == "mixed":
        return [f"check calls the copy ready {where}: {said.strip()}"]
    if not ready and state != "mixed":
        return [f"check refuses the {state} copy {where}: {said.strip()}"]
    return []


def sums(vm: VM) -> dict[str, str]:
    """The checksum of each program in the copy that is there."""
    said = vm.must(f"cd {MNT} && sha256sum {' '.join(PLACED)} 2>/dev/null || :")
    return {line.split()[1]: line.split()[0] for line in said.splitlines()}


def update(
    vm: VM, programs: Mapping[str, bytes], password: str, work: Path
) -> list[str]:
    """Make the copy one of an older release and update it by the guide's
    commands: one after the other with a look after each and after each file cut
    in half, and then all at once, as a person pastes them."""
    commands = update_commands(GUIDE.read_text(encoding="utf-8"))
    person(vm)
    past = {name: older(data) for name, data in programs.items()}
    digests = [
        {name: hashlib.sha256(data).hexdigest() for name, data in release.items()}
        for release in (past, programs)
    ]
    vm.must(f"mkdir -p {MNT}/new /run/cell-old")
    for name in programs:
        vm.put(past[name], f"/run/cell-old/{name}")
        # As a program saved in a session: no one may start it yet.
        vm.put(programs[name], f"{MNT}/new/{name}")
    vm.must(f"chmod 600 {MNT}/new/*")
    # Written into the files that are there, which keeps their labels.
    set_back = "; ".join(
        [
            "set -e",
            *(f"cat /run/cell-old/{x} > {MNT}/{at}" for at, x in PLACED.items()),
            f"cp {MNT}/usr/local/sbin/nails {MNT}/{LEFT}",
            "sync",
        ]
    )
    vm.must(set_back)
    wrong: list[str] = []
    looks = []

    def look(where: str) -> str:
        held = sums(vm)
        state = state_of(held, *digests)
        runs = held.get(PROGRAM) in [release["nails"] for release in digests]
        done = typed(vm, ["sudo", f"{MNT}/nails", "check"], password)
        looks.append(f"=== {where}: {state}, ended {done.returncode}\n{done.stdout}")
        wrong.extend(cut_wrong(where, state, done.stdout, runs))
        return state

    def shell(lines: list[str]) -> None:
        done = typed(vm, ["bash", "-ec", "\n".join(lines)], password)
        if done.returncode != 0:
            wrong.append(f"the guide's update failed: {lines}: {done.stdout.strip()}")

    if look("before the update") != "old":
        wrong.append("the copy was not made one of an older release")
    seen = set()
    for number, command in enumerate(commands[1:-1], 1):
        before = sums(vm)
        shell([commands[0], command])
        seen.add(look(f"cut after command {number}, {command!r}"))
        now = sums(vm)
        changed = [at for at in PLACED if now.get(at) != before.get(at)]
        for at in changed[1:]:
            # The command stopped between two whole files: this one is still old.
            vm.must(f"cat /run/cell-old/{PLACED[at]} > {MNT}/{at}")
            seen.add(look(f"cut before {at}"))
            shell([commands[0], command])
        for at in changed:
            vm.must(f"cd {MNT} && truncate -s $(($(stat -c %s {at}) / 2)) {at}")
            seen.add(look(f"cut in the middle of {at}"))
            shell([commands[0], command])
    if "mixed" not in seen:
        wrong.append("no cut left programs of two releases, so none was judged")
    vm.must(f"{set_back}; chmod 600 {MNT}/new/*")
    shell(commands)
    if look("after the whole update") != "new":
        wrong.append(f"the update left other programs than the new ones: {sums(vm)}")
    owners = vm.must(f"cd {MNT} && stat -c '%u:%g:%a' {' '.join(PLACED)}").split()
    if set(owners) != {"0:0:755"}:
        wrong.append(f"the updated programs have the owners and modes {owners}")
    left = vm.ssh(
        f"cd {MNT} && [ ! -e {LEFT} ] && [ $(readlink nails) = usr/local/sbin/nails ]"
    )
    if left.returncode != 0:
        wrong.append(f"the update left {LEFT} or another link at nails")
    (work / "update.log").write_text("\n".join(looks))
    print("\n".join(looks), flush=True)
    return wrong
