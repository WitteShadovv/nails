"""The host side of the kexec harness: the strict oracle and its tables.

The NixOS test driver imports this package through ``extraPythonPackages``
(``nix/kexec-tests/default.nix``). It imports the block-write oracle's core
from ``nails_e2e`` and never changes it: the drive list, the dirty-bitmap
reader and the range arithmetic are the landed oracle's, the verdict is this
package's own (:mod:`nails_kexec.verdict`).
"""
