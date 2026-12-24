# Configuration reference

NAILS reads two files on the volume. Neither is needed for a first entry on
every volume.

| File | Read by | Holds |
|---|---|---|
| `etc/nails/kexec.conf` | `init`, `check`, `activate` | what the entry may accept, and the network mode |
| `config/nails.toml` | `verify`, `config` | mostly settings of releases before 0.4.0, which do nothing now |

The volume's system itself is configured like any other system: on NixOS
through the configuration you give to `init`, on a clone inside a session.

## The volume's settings file

The file is `etc/nails/kexec.conf` below the volume's top, for example
`/mnt/data/etc/nails/kexec.conf`. Without it every setting keeps its default.
On NixOS write it before `init`; for a clone write it after `init --clone`,
which takes only an empty volume. `init --clone` writes `accept-visible-header`
itself when you answer `yes` to its question about the header.

It holds one setting per line. Blank lines and lines that start with `#` are
skipped. Any other line stops `nails` with `settings-line`, so an older version
never skips a setting it does not know. A file that cannot be read stops it
with `settings-unreadable`.

| Line | Effect |
|---|---|
| `accept-drive-log <serial>` | The NVMe drive with that serial number may keep a persistent event log. Without the line such a drive in the computer, the volume's or another, stops the entry (`drive-log`). One line per drive. |
| `accept-controller-log <uuid>` | The computer with that system UUID may have a management controller, whose log dates every start and power-off. Without the line such a computer stops the entry (`management-log`). |
| `accept-visible-header` | Enter a volume that starts with a LUKS or BitLocker header, which shows anyone who reads the disk that an encrypted volume is there. Without the line such a volume stops the entry (`visible-header`). |
| `network tor` | The volume's system sends its traffic through a local Tor, behind a packet filter. Only for a NixOS system that `init` builds: run `init` again after you add or remove the line (`network-mode`). Read [The Tor mode](kexec-preview.md#the-tor-mode) first. |
| `identity own` | The volume's system keeps a host name, machine-id and addresses of its own. A router's log then shows a second computer on the decoy's network card, with the time of every session. On a NixOS system, run `init` again after you add or remove the line, and give it a machine-id of its own in a session (`systemd-id128 new > /etc/machine-id`). Without the line, every `activate` hands over the decoy's: read [The network identity](kexec-preview.md#the-network-identity). |

A NixOS configuration for the volume has one option of NAILS's own,
`desktop.colour`, the colour of the [session marker](gui.md#the-session-marker):
`teal` (the default), `green`, `blue`, `purple`, `red` or `slate`. Set it only
in a configuration that is kept on the volume.

## nails.toml

`verify` and `nails config` read `config/nails.toml` next to the program, after
resolving links, or the file `--config` names. Where `init` put the program in
`usr/local/sbin`, the file is at the top of the volume, not beside it. `activate`, `check`,
`deactivate`, `emergency`, `status` and `init` never read it.

You do not need this file. An old one keeps loading, so nothing breaks if it is
still there. A key that nothing reads any more is left out with a warning
([below](#keys-nothing-reads-any-more)):

```toml
# the only key you may want: where the volume is, if nails is not on its top
hidden_volume_root = "/mnt/data"
```

Unknown keys, values of the wrong type and TOML errors are refused with one
line that names the file and the place (exit 3).

| Command | Purpose |
|---|---|
| `nails config path` | Print the resolved file and whether it exists |
| `nails config show` | Print every value and where it comes from |
| `nails config show --example` | Print a commented example |
| `nails config validate [PATH]` | Check a file without using it |
| `nails config set KEY VALUE...` | Set one key, keeping comments and other keys |
| `nails config unset KEY...` | Remove keys, so their defaults apply |

`config set` and `config unset` write only on the volume the running `nails`
lies on, and refuse a file anywhere else, a link on the way to it, and a change
that would leave the file invalid. They also refuse where the volume has no such
file yet, and in a session, where the volume is the running system itself. Edit
the file with an editor there. In a session it is `/config/nails.toml`. That is
the better way, since on the decoy the command line would reach the decoy's
journal.

In a session, give `verify` and `config` the file with
`--config /config/nails.toml`. Without it they look for
`/usr/local/sbin/config/nails.toml`, beside the program.

### Path rules

- Every path is absolute, with no `.` or `..` part and no newline.
- `hidden_volume_root` is not `/` and holds no `,` or `:`.
- `state_file_path` and `log_path` lie inside `hidden_volume_root`.
- No existing directory on the way to one of them is a link.

### Keys

Nested keys are written with dots: `window.emergency` is the `emergency` key of
the `[window]` table.

<!-- BEGIN config-keys -->
| Key | Type | Default | Effect |
|---|---|---|---|
| `hidden_volume_root` | path | derived from the binary location | Read by `verify` and `config`. Root of the volume. Unset, it is the volume the `nails` program lies on: the directory that holds it (links resolved), or the one above `usr/local/sbin`, where `init` puts it. On the volume leave it unset, so the file keeps working when the volume is mounted somewhere else. See [Path rules](#path-rules). |
| `state_file_path` | path | `<hidden_volume_root>/state.json` | Read by `verify`, which reports the state file of a release before 0.4.0 where one is left. Must lie inside `hidden_volume_root`. |
| `log_path` | path | `<hidden_volume_root>/logs` | Read by `verify`, which looks there for old log files. Nothing writes a log there any more. Must lie inside `hidden_volume_root`. |
| `session_mounts.read_only` | boolean | `false` | No effect on a session. `verify` still reads it, to tell a leftover of a release before 0.4.0 from an expected file. |
| `window.emergency` | `"poweroff"` or `"reboot"` | `"poweroff"` | No effect. A setting of releases before 0.4.0; only its form is checked. |
<!-- END config-keys -->

The Key and Default columns are generated from the code, and
`nails-core/tests/config_reference.rs` fails when this page and the code
disagree. After adding or changing a key, regenerate them with
`NAILS_REGEN_CONFIG_DOCS=1 cargo test -p nails-core --test config_reference`
and describe any new row.

### Keys nothing reads any more

These keys set up the session of the releases before 0.4.0, which was entered
with a soft-reboot: `minimum_space_mb`, `rebuild_space_mb`,
`show_opsec_reminders`, `nixos_flake`, `session_mounts.alert`, and every key of
the tables `persona`, `backend_watch` and `sleep_policy`.

A file that still has one is valid. The key has no effect, whatever its value.
`nails verify`, `nails config show` and `nails config validate` name it in a
warning on stderr. `nails config validate --json` also lists it under `retired`.
`nails config unset KEY` takes it out of the file, and the warning prints that line ready to run,
with `--config` when the file is not the one beside `nails`. It also takes a key
of those tables that no release had, or a whole table (`persona`). `nails config
set` refuses all of them.

The window shows no such warning: it asks `nails` for no setting. Run `nails
config validate` to see whether a file still has one.
