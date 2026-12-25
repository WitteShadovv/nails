# Shell history forensics

This page says where a shell can record what you type on the decoy and what NAILS
does about it. The rules for everyday use are in the [operator guide](operator-guide.md#history-off-on-the-decoy).

The hidden session has a system and home directories of its own on the volume,
so what you type there is saved there. The risk is the **decoy** shell in which
you unlock the volume and run `nails`.

## Where shell history persists

| Surface | Example location | Notes |
|---------|------------------|-------|
| History files | `~/.bash_history`, `~/.zsh_history`, `/root/.bash_history` | Written when the shell ends, or after each command, depending on its settings. |
| Shell memory | the running process | Written to the file when the shell ends or gets `SIGHUP`. |
| Systemd journal | `journalctl` | `sudo` logs every command line. |
| Audit log | `/var/log/audit/` | Can hold every program start. |
| Process accounting | `/var/log/account/pacct` | When `acct` is on. |
| Terminal recorders | `script`, `ttyrec`, a multiplexer's log | Hold everything the terminal shows. |

## What NAILS does

1. **It kills the decoy's interactive shells before the restart.** The
   shutdown would send them `SIGHUP`, on which bash writes its history. After
   the final checks, and before it loads the kernel, `activate` sends `SIGKILL`
   to them instead, yours included, so they write nothing.
2. **It warns about a shell that writes at once**
   (`incremental-history-flush`): zsh with `INC_APPEND_HISTORY`,
   `SHARE_HISTORY` or `INC_APPEND_HISTORY_TIME`, bash with `history -a` or
   `history -w` in `PROMPT_COMMAND`, fish outside private mode. No kill takes
   back what such a shell has written. This is only a warning. For zsh it always
   comes, because NAILS does not read zsh's startup files.
3. **It refuses a journal, syslog or audit log on a disk**
   (`log-journal`, `log-syslog`, `log-audit`).
4. **It never touches a history file on the decoy.** Reading or changing one
   would leave a new time stamp.

NAILS does not change the decoy's shell settings. Turning history off is up to
you.

## What the kill does not cover

- `init`, `check` and `status` kill no shell. A shell with history on saves
  those commands when it ends.
- A new shell starts with its history on, whatever you set in the one before. A root
  shell from `su` or `sudo -i` saves to `/root/.bash_history`.
- NAILS knows shells by the name of their process: sh, bash, dash, the Korn and
  C shells, yash, zsh, fish, nu, elvish and xonsh. A shell of another name is
  not killed.
- A terminal multiplexer that ends its session when the last client goes (tmux
  with `destroy-unattached`, screen with `autodetach off`, zellij with
  `on_force_close "quit"`) can hang up the shells in its panes itself, before
  the kill reaches them.
- A terminal or a history tool (atuin, for one) that saves by itself.

So type every command that names the volume with history off from the start, in each
shell you open:
`set +o history` in bash, `unset HISTFILE` in zsh, `fish --private`.

If you forgot it, type `unset HISTFILE` in that bash or zsh before it ends. The shell then
writes nothing from its memory to the file. Lines that it saved as you typed them stay there.

## Why deletion alone is not enough

- A file system's journal can keep recent blocks after the file is gone.
- Snapshots on btrfs or ZFS keep the old version.
- Freed blocks keep their contents until something overwrites them.
- An SSD can keep old copies out of the operating system's reach.

So make sure the line is never written.

## Checking the decoy

```bash
cat ~/.bash_history ~/.zsh_history 2>/dev/null
sudo cat /root/.bash_history
```

If one of them names the volume or NAILS, deleting the line does not undo it,
for the reasons above.
