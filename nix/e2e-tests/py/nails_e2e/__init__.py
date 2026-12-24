"""The block-write oracle's core (``blockwrites``), which the kexec harness's
host side (nix/kexec-tests/py) imports to judge every write a run's drives
took.

``session`` and ``stall`` are the soft-reboot suite's glue that
``blockwrites`` still reaches: its control run follows a soft-reboot
(``blockwrites._control``). They leave once the oracle core moves under the
kexec harness.
"""
