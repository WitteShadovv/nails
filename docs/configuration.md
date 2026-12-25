# Configuration reference

NAILS reads two files on the volume. Neither is needed for a first entry on
every volume.

| File | Read by | Holds |
|---|---|---|
| `etc/nails/kexec.conf` | `init`, `check`, `activate` | what the entry may accept, and the network mode |
| `config/nails.toml` | `verify`, `config` | mostly settings of releases before 0.4.0, which do nothing now |

You configure the volume's system like any other system. On NixOS that is the
[configuration you give to `init`](kexec-install.md#the-volumes-system). Change either kind
inside a session, and on NixOS run `init` again on the decoy after that.

## The volume's settings file

The file is `etc/nails/kexec.conf` below the volume's top, for example
`/mnt/data/etc/nails/kexec.conf`. Without it every setting keeps its default. On NixOS
write it before `init`. For a clone write it after `init --clone`, which takes only an
empty volume. `init --clone` writes `accept-visible-header` itself when you answer `yes`
to its question about the header.

Do not open the file with an editor on the decoy, whose disk would keep its name.
[This command](kexec-install.md#the-settings-file) adds a line without one.

It holds one setting per line. Blank lines and lines that start with `#` are
skipped. Any other line stops `nails` with `settings-line`, so an older version
never skips a setting it does not know. A file that cannot be read stops it
with `settings-unreadable`.

| Line | Effect |
|---|---|
| `accept-drive-log <serial>` | The NVMe drive with that serial number may keep a persistent event log. Without the line such a drive in the computer, the volume's or another, stops the entry (`drive-log`). One line per drive. |
| `accept-controller-log <uuid>` | The computer with that system UUID may have a management controller, whose log dates every start and power-off. Without the line such a computer stops the entry (`management-log`). |
| `accept-visible-header` | You can enter a volume that starts with a LUKS or BitLocker header. The header shows anyone who reads the disk that an encrypted volume is there. Without the line such a volume stops the entry (`visible-header`). |
| `network tor` | The volume's system sends its traffic through a local Tor behind a packet filter. This works only for a NixOS system that `init` builds. Run `init` again after you add or remove the line (`network-mode`). Read [The Tor mode](kexec-preview.md#the-tor-mode) first. |
| `identity own` | The volume's system keeps a host name, machine-id and addresses of its own. A router's log then shows a second computer on the decoy's network card with the time of every session. On a NixOS system, run `init` again after you add or remove the line. Then give it a machine-id of its own in a session (`systemd-id128 new > /etc/machine-id`). Without the line every `activate` hands over the decoy's. Read [The network identity](kexec-preview.md#the-network-identity) first. |

NAILS adds one option to the volume's NixOS configuration. `desktop.colour` is the colour
of the [session marker](gui.md#the-session-marker). It is `teal` by default and can be
`green`, `blue`, `purple`, `red` or `slate`. Set it only in a configuration that is kept
on the volume.

## nails.toml

You do not need this file. Only `verify` and `nails config` read it. They look for
`config/nails.toml` next to the program after resolving links, or for the file `--config`
names. Where `init` put the program in `usr/local/sbin`, the file is at the top of the
volume instead.

A file from 0.3.0 keeps loading with one exception. If it has the line
`accept_persistent_decoy`, delete that line by hand. There is no such override any more,
and `verify` and `nails config` refuse the file with it (exit code 3). A file from an older
release can have more keys that are refused. The message names the key each time. Every
other key that nothing reads any more is left out with a warning
([below](#keys-nothing-reads-any-more)).

```toml
# the only key you may want: where the volume is, if nails is not on its top
hidden_volume_root = "/mnt/data"
```

Unknown keys, values of the wrong type and TOML errors are refused with one line that
names the file and the place. The exit code is 3.

| Command | Purpose |
|---|---|
| `nails config path` | Print the resolved file and whether it exists |
| `nails config show` | Print every value and where it comes from |
| `nails config show --example` | Print a commented example |
| `nails config validate [PATH]` | Check a file without using it |
| `nails config set KEY VALUE...` | Set one key and keep comments and other keys |
| `nails config unset KEY...` | Remove keys, so their defaults apply |

`config set` and `config unset` write only on the volume the running `nails` lies on. They
refuse a file anywhere else, a link on the way to it and a change that would leave the file
invalid. They also refuse where the volume has no such file yet.

They refuse in a session too, where the volume is the running system itself. Edit
`/config/nails.toml` there with an editor. That is the better way, because on the decoy the
command line would reach the decoy's journal.

In a session, give `verify` and `config` the file with `--config /config/nails.toml`. Without
it they look for `/usr/local/sbin/config/nails.toml` beside the program.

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
| `window.emergency` | `"poweroff"` | `"poweroff"` | No effect. The window's Emergency control always powers the computer off, because a restart can leave the volume's keys in memory. A file from before 0.4.0 with `"return"` or `"reboot"` still loads, with a warning. |
<!-- END config-keys -->

The Key and Default columns are generated from the code, and
`nails-core/tests/config_reference.rs` fails when this page and the code
disagree. After adding or changing a key, regenerate them with
`NAILS_REGEN_CONFIG_DOCS=1 cargo test -p nails-core --test config_reference`
and describe any new row.

### Keys nothing reads any more

These keys set up the sessions of releases before 0.4.0:

- `minimum_space_mb` and `rebuild_space_mb`
- `show_opsec_reminders`
- `nixos_flake`
- `session_mounts.alert`
- every key of the tables `persona`, `backend_watch` and `sleep_policy`

A file that still has one is valid. The key has no effect, whatever its value. `nails verify`,
`nails config show` and `nails config validate` name it in a warning on stderr.
`nails config validate --json` also lists it under `retired`.

`nails config unset KEY` takes it out of the file. The warning prints that line ready to
run, with `--config` when the file is not the one beside `nails`. It also takes a whole
table such as `persona`, or a key of those tables that no release had. `nails config set`
refuses all of them.

The window shows no such warning, because it asks `nails` for no setting. Run
`nails config validate` to see whether a file still has one.
