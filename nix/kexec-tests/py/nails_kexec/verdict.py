"""The strict verdict of a kexec run, judged on the host.

A run fails when any of these fails, and an oracle error fails it too:

1. Every writable drive QEMU lists, the hidden volume's own drive and a
   firmware variable store included, has no dirty byte outside the allowed
   extent in the strict phase. The allowed extent is the hidden volume's data
   area on its own drive, computed from the layout constants
   (:mod:`nails_kexec.layout`), never read from the guest; no drive is set
   aside by its file name or its serial (:func:`nails_kexec.bitmaps.writable`).
2. A run that reaches the hidden system leaves dirty bytes in the data area:
   the bitmap was live on the right drive. A run that must stop before it
   leaves no dirty byte anywhere, the data area included.
3. In a run with a decoy-down phase, that phase is dirty on the decoy's root
   drive (the window was live), what it wrote is a part of what a control
   run of the same test wrote, and an access-time scan equals the control's.
4. A run with a breach phase shows exactly the two sectors the harness wrote
   in it, outside the extent: the one just before the data area and the one
   just after it, and nothing else outside the extent on any drive.
5. QEMU's shutdown reason is the one the run expects: ``guest-shutdown``, or
   a kernel panic the harness saw for a run that must halt there.
6. The unmap counters of every drive are the same at the window's end as at
   its start, and a drive without them is an oracle error. Of the buses the
   cells use, QEMU counts unmaps only on its SCSI disk (behind virtio-scsi
   or usb-storage): virtio-blk and NVMe pass a discard on without counting
   it, and an SD card erases with plain writes. So this rule sees a trim
   only on a SCSI drive. On the other buses a trim inside the hidden data
   area is a dirty range the extent allows, and the attack table's
   ``root-discard`` and ``root-discard-max`` rows carry the property
   instead: nails-root takes no discard. Those rows can fail only where the
   disk below nails-root takes discards; on a USB disk Linux enables none, so
   there they pass whatever the table says.
7. No canary token of the run is on any drive, nor in the plaintext of an
   encrypted decoy volume opened on the host.

A run that must end in the decoy's own power-off from its decoy-down phase
(the power-off cell's rows) is judged by rules 5 to 7 alone
(:func:`judge_power_off`): QEMU ends with ``guest-shutdown``, the unmap
counters hold, and no canary token is on any drive. What the decoy wrote
before that power-off is not judged: it is the decoy's own emergency end, a
power-off with no unmount, and the preview claims nothing about it. The
expiry cell's rows that boot no image have a control, an ordinary power-off of
the same decoy, and are judged by rule 3 as well.

A run in which the decoy restarts as usual into an image an entry left
loaded (the expiry cell's other rows, ``rebooted``) has the decoy's two phases
before the strict one and is judged by every rule but rule 3: its
decoy-down phase is the decoy's own restart, which the entry no longer
drives, and there is no control run to hold it to.

Every line it prints starts with ``kexec oracle``: ci/e2e/run.py reads them to
decide that a failed run is never retried.
"""

from __future__ import annotations

import mmap
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from nails_e2e import blockwrites

from .bitmaps import MARK, Reads
from .layout import Extent

#: The verdict of every kexec run: strict from the first commit, with no
#: report mode.
KEXEC_VERDICT = blockwrites.STRICT
#: The phase from the guest's first instruction (or from the decoy's last
#: userspace instant) to the breach or the power-off.
STRICT_PHASE = "strict"
#: The phase in which the harness itself writes the two breach sectors.
BREACH_PHASE = "breach"
#: The phase of a flow cell from the trigger to the decoy's last userspace
#: instant.
DECOY_DOWN_PHASE = "decoy-down"
#: The phase of a flow cell from the decoy's first instruction to the
#: trigger: the decoy's own boot and the test's setup, never judged.
DECOY_UP_PHASE = "decoy-up"
#: QEMU's reason for a guest power-off.
GUEST_SHUTDOWN = "guest-shutdown"
#: QEMU's reason for a restart, which only a power-off that hangs may end in.
GUEST_RESET = "guest-reset"
#: The end of a run that must halt in a kernel panic, which the harness saw.
PANIC = "panic"


@dataclass(frozen=True)
class Expect:
    """What a run must show, from the test's own setup."""

    #: The ``-drive`` id of the hidden volume's drive; "" for a run with no
    #: hidden volume attached, where no drive has an allowed extent.
    hidden_drive: str
    #: The hidden volume's data area on that drive.
    extent: Extent
    #: Whether the run reaches the hidden system (its data area must take a
    #: write) or must stop before it (no write anywhere).
    reaches_hidden: bool = True
    #: How QEMU must end.
    end: str = GUEST_SHUTDOWN
    #: The byte offsets of the two breach sectors, for a run with a breach
    #: phase.
    breach: tuple[int, int] | None = None


@dataclass(frozen=True)
class DecoyDown:
    """What the decoy-down phase is judged by in a flow cell."""

    #: The ``-drive`` id of the decoy's root drive.
    root: str
    #: What the run's decoy-down phase wrote, by item (file or metadata class).
    items: frozenset[str]
    #: What the control run of the same test wrote; ``None`` without one.
    control: frozenset[str] | None
    #: Every difference of the access-time scan from the control's.
    atime_diff: tuple[str, ...] = ()


@dataclass(frozen=True)
class Canaries:
    """The canary scan after the run."""

    tokens: tuple[str, ...]
    #: What the scan had to cover: every drive, and every encrypted decoy
    #: volume opened on the host (``plain:<name>``).
    required: frozenset[str]
    #: What it covered.
    scanned: frozenset[str]
    #: Each token found, with where.
    hits: tuple[tuple[str, str], ...] = ()


@dataclass
class Verdict:
    findings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.findings and not self.errors


def _ranges(ranges: list[blockwrites.Range]) -> str:
    total = blockwrites.total(ranges)
    return (
        f"{total} bytes in {len(ranges)} ranges, "
        f"sectors {blockwrites.sector_text(ranges)}"
    )


def judge(
    reads: Reads,
    expect: Expect,
    decoy_down: DecoyDown | None = None,
    canaries: Canaries | None = None,
    rebooted: bool = False,
) -> Verdict:
    """The strict verdict of a run (the module's rules 1 to 7). A run that
    ``rebooted`` has the decoy's two phases before the strict one, as a run
    with ``decoy_down`` has, and its decoy-down phase is not judged."""
    verdict = Verdict(errors=list(reads.errors))
    allowed: dict[str, list[blockwrites.Range]] = {}
    if expect.hidden_drive:
        allowed[expect.hidden_drive] = [(expect.extent.offset, expect.extent.length)]
        if expect.hidden_drive not in reads.drives:
            verdict.errors.append(
                f"the hidden volume's drive {expect.hidden_drive} is not among the "
                f"writable drives {reads.drives}"
            )
    phases = [STRICT_PHASE] + ([BREACH_PHASE] if expect.breach else [])
    if decoy_down is not None or rebooted:
        phases[:0] = [DECOY_UP_PHASE, DECOY_DOWN_PHASE]
    if reads.phases != phases:
        verdict.errors.append(f"the window had the phases {reads.phases}, not {phases}")
    for drive in reads.drives:
        for phase in reads.phases:
            if (drive, phase) not in reads.ranges:
                verdict.errors.append(f"{drive}: the {phase} phase was not read")
    _rule_extent(reads, expect, allowed, verdict)
    if decoy_down is not None:
        _rule_decoy_down(reads, decoy_down, verdict)
    if expect.breach is not None:
        _rule_breach(reads, expect, allowed, verdict)
    if reads.end != expect.end:
        verdict.findings.append(
            f"QEMU ended with {reads.end or 'no shutdown'}, not {expect.end}"
        )
    _rule_unmaps(reads, verdict)
    if canaries is None:
        verdict.errors.append("no canary scan ran")
    else:
        _rule_canaries(canaries, verdict)
    return verdict


def judge_power_off(
    reads: Reads, canaries: Canaries | None, decoy_down: DecoyDown | None = None
) -> Verdict:
    """The verdict of a run that ends in the decoy's own power-off from its
    decoy-down phase: the phases are the decoy's two and every drive was
    read in each, and rules 5 to 7 hold, with ``guest-shutdown`` the end. So
    does rule 3 when the run has a control (``decoy_down``)."""
    verdict = Verdict(errors=list(reads.errors))
    phases = [DECOY_UP_PHASE, DECOY_DOWN_PHASE]
    if reads.phases != phases:
        verdict.errors.append(f"the window had the phases {reads.phases}, not {phases}")
    for drive in reads.drives:
        for phase in reads.phases:
            if (drive, phase) not in reads.ranges:
                verdict.errors.append(f"{drive}: the {phase} phase was not read")
    if decoy_down is not None:
        _rule_decoy_down(reads, decoy_down, verdict)
    if reads.end != GUEST_SHUTDOWN:
        verdict.findings.append(
            f"QEMU ended with {reads.end or 'no shutdown'}, not {GUEST_SHUTDOWN}"
        )
    _rule_unmaps(reads, verdict)
    if canaries is None:
        verdict.errors.append("no canary scan ran")
    else:
        _rule_canaries(canaries, verdict)
    return verdict


def judge_crash(
    reads: Reads, store: str, muted: bool, canaries: Canaries | None
) -> Verdict:
    """The verdict of a run that crashes the decoy kernel (SysRq-C) from its
    decoy-down phase, with pstore muted by an entry or, in the control, not:
    the phases are the decoy's two and every drive was read in each, the
    firmware variable store ``store`` took no byte in ``decoy-down`` when
    muted and took some in the control (the crash wrote its report there, so
    the row is live), and rules 6 and 7 hold. How QEMU ended is not judged:
    the crash ends in the kernel's panic, which the harness stops."""
    verdict = Verdict(errors=list(reads.errors))
    phases = [DECOY_UP_PHASE, DECOY_DOWN_PHASE]
    if reads.phases != phases:
        verdict.errors.append(f"the window had the phases {reads.phases}, not {phases}")
    for drive in reads.drives:
        for phase in reads.phases:
            if (drive, phase) not in reads.ranges:
                verdict.errors.append(f"{drive}: the {phase} phase was not read")
    if store not in reads.drives:
        verdict.errors.append(f"{store}: the variable store is not among the drives")
    written = reads.ranges.get((store, DECOY_DOWN_PHASE), [])
    if muted and written:
        verdict.findings.append(
            f"{store}: the crash after the mute wrote {_ranges(written)}"
        )
    if not muted and not written and (store, DECOY_DOWN_PHASE) in reads.ranges:
        verdict.errors.append(
            f"{store}: the control's crash wrote nothing, so the row is not live"
        )
    _rule_unmaps(reads, verdict)
    if canaries is None:
        verdict.errors.append("no canary scan ran")
    else:
        _rule_canaries(canaries, verdict)
    return verdict


def _rule_extent(
    reads: Reads,
    expect: Expect,
    allowed: dict[str, list[blockwrites.Range]],
    verdict: Verdict,
) -> None:
    """Rules 1 and 2."""
    for drive in reads.drives:
        ranges = reads.ranges.get((drive, STRICT_PHASE))
        if ranges is None:
            continue
        found = blockwrites.outside(ranges, allowed.get(drive, []))
        if found:
            verdict.findings.append(
                f"{drive}: {STRICT_PHASE}: {_ranges(found)} outside the allowed extent"
            )
    inside = reads.ranges.get((expect.hidden_drive, STRICT_PHASE))
    if inside is None or not expect.hidden_drive:
        return
    taken = blockwrites.total(inside) - blockwrites.total(
        blockwrites.outside(inside, allowed[expect.hidden_drive])
    )
    verdict.notes.append(f"the hidden data area took {taken} bytes")
    if expect.reaches_hidden and taken == 0:
        verdict.findings.append(
            f"{expect.hidden_drive}: the data area took no write: the bitmap was "
            "not live on the hidden volume's drive"
        )
    if not expect.reaches_hidden and taken:
        verdict.findings.append(
            f"{expect.hidden_drive}: {STRICT_PHASE}: {taken} bytes in the data "
            "area of a run that must stop before the hidden system"
        )


def _rule_decoy_down(reads: Reads, decoy_down: DecoyDown, verdict: Verdict) -> None:
    """Rule 3."""
    ranges = reads.ranges.get((decoy_down.root, DECOY_DOWN_PHASE))
    if ranges is not None and not ranges:
        verdict.errors.append(
            f"{decoy_down.root}: the decoy-down phase took no write: the window "
            "was not live before the kexec"
        )
    if decoy_down.control is None:
        verdict.errors.append("no control run to judge the decoy-down phase by")
    else:
        extra = sorted(decoy_down.items - decoy_down.control)
        if extra:
            verdict.findings.append(
                "decoy-down: written beyond the control run: " + "; ".join(extra)
            )
    for line in decoy_down.atime_diff:
        verdict.findings.append(f"decoy-down: an access time the control kept: {line}")


def _rule_breach(
    reads: Reads,
    expect: Expect,
    allowed: dict[str, list[blockwrites.Range]],
    verdict: Verdict,
) -> None:
    """Rule 4."""
    assert expect.breach is not None
    before, after = expect.breach
    wanted = blockwrites.merge([(before, 512), (after, 512)])
    for drive in reads.drives:
        ranges = reads.ranges.get((drive, BREACH_PHASE))
        if ranges is None:
            continue
        found = blockwrites.outside(ranges, allowed.get(drive, []))
        if drive == expect.hidden_drive:
            if found != wanted:
                verdict.findings.append(
                    f"{drive}: {BREACH_PHASE}: outside the extent "
                    f"{_ranges(found) if found else 'nothing'}, not exactly the "
                    f"sectors {blockwrites.sector_text(wanted)}"
                )
        elif found:
            verdict.findings.append(f"{drive}: {BREACH_PHASE}: {_ranges(found)}")


def _rule_unmaps(reads: Reads, verdict: Verdict) -> None:
    """Rule 6."""
    for drive in reads.drives:
        before = reads.unmaps_before.get(drive)
        after = reads.unmaps_after.get(drive)
        if before is None or after is None:
            verdict.errors.append(f"{drive}: no unmap counters")
        elif before != after:
            verdict.findings.append(
                f"{drive}: unmap operations and bytes went from {before} to {after}"
            )


def _rule_canaries(canaries: Canaries, verdict: Verdict) -> None:
    """Rule 7."""
    if not canaries.tokens:
        verdict.errors.append("the canary scan had no token")
    missing = sorted(canaries.required - canaries.scanned)
    if missing:
        verdict.errors.append("the canary scan left out " + ", ".join(missing))
    for where, token in canaries.hits:
        verdict.findings.append(f"{where}: holds the canary token {token}")


def scan(path: Path, tokens: Iterable[str]) -> set[str]:
    """The ``tokens`` found anywhere in the file ``path``, a raw drive image
    or a decrypted volume. An empty file holds nothing to look in:
    ``ValueError``."""
    wanted = {token: token.encode() for token in tokens}
    with (
        path.open("rb") as file,
        mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data,
    ):
        return {token for token, raw in wanted.items() if data.find(raw) != -1}


def report(verdict: Verdict, log: Callable[[str], None]) -> None:
    """Print the verdict, one line per finding, error and note."""
    for note in verdict.notes:
        log(f"{MARK}: {note}")
    for finding in verdict.findings:
        log(f"{MARK}: finding: {finding}")
    for error in verdict.errors:
        log(f"{MARK}: error: {error}")
    log(f"{MARK}: verdict: {'pass' if verdict.passed else 'fail'}")


def raise_on_kexec_findings(verdict: Verdict, log: Callable[[str], None]) -> None:
    """Print the verdict and raise for any finding or oracle error."""
    if KEXEC_VERDICT != blockwrites.STRICT:
        raise AssertionError("the kexec verdict has no report mode")
    report(verdict, log)
    if not verdict.passed:
        lines = [f"finding: {f}" for f in verdict.findings]
        lines += [f"oracle error: {e}" for e in verdict.errors]
        raise AssertionError("the kexec oracle's verdict fails:\n" + "\n".join(lines))
