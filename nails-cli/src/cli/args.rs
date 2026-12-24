// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! CLI argument definitions
//!
//! Output and logging options live in [`GlobalArgs`] and are accepted before or
//! after the subcommand (`nails -q status` and `nails status -q` are the same).
//! Each subcommand has its own argument struct holding only what that command
//! means.

use clap::error::ErrorKind;
use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand, ValueEnum, ValueHint};
use std::ffi::OsString;
use std::path::PathBuf;

/// The workflow description shown in `nails --help` (long form).
const ROOT_LONG_ABOUT: &str = "\
Run a hidden system on a decoy Linux system.

NAILS starts the hidden system that lives on an encrypted volume: `activate`
checks the decoy, shuts it down and starts the volume's own kernel with kexec.
The decoy's disks stay closed while the hidden system runs; what the decoy held
in memory stays there until it is overwritten or the power is off. A hidden
session never goes back to the decoy: it ends in a power-off.
The program lives on the volume, so you run it by its full path from the
mounted volume (e.g. `sudo /mnt/data/nails check`), never from a copy on the
decoy disk.

The workflow has four steps:
  1. Open and mount the volume (e.g. unlock the LUKS volume).
  2. `init` once, to install the hidden system onto the volume: a NixOS
     configuration (`init <flake>#<configuration>`) or a copy of this system
     (`init --clone`).
  3. `check`, then `activate` to enter the hidden system.
  4. `deactivate` to end the session and power off, or `emergency` to power
     off at once.";

const EXIT_STATUS_HELP: &str = "\
EXAMPLES:
  # Run by full path from the mounted volume, never from a decoy copy.
  # In the hidden session the volume is /, so the program is /nails.
  sudo /mnt/data/nails init --clone     Copy this system onto the volume (once)
  sudo /mnt/data/nails check            The readiness report, entering nothing
  sudo /mnt/data/nails activate         Enter the hidden system
  sudo /nails deactivate                End the hidden session and power off
  sudo /nails emergency                 Power off at once
  source <(/nails completions bash)     Load completions in the session

EXIT STATUS:
  0    success
  1    the operation failed, or an entry verb refused
  2    command-line usage error
  3    the configuration file or environment was unusable
  4    a pre-flight check refused the operation
  5    the operation needs privileges it did not have
  6    the on-disk state could not be trusted
  7    a degraded or interrupted session, or an incomplete cleanup
  8    the host is not one NAILS can operate on
  9    completed, but with a warning the caller should act on
  10   verify found warnings
  11   verify found critical artifacts
  130  cancelled: a declined prompt, or a signal (SIGINT/SIGTERM)";

#[derive(Parser, Debug)]
#[command(name = "nails")]
#[command(version)]
#[command(about = "Run a hidden system on a decoy Linux system", long_about = ROOT_LONG_ABOUT)]
#[command(after_long_help = EXIT_STATUS_HELP)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Commands,
}

impl Cli {
    /// Parse the process arguments, exiting with a usage error (code 2) on
    /// failure. Under `--json` a usage error is one error envelope on stdout
    /// (see [`crate::cli::main_guard::exit_on_clap_error`]).
    pub fn parse_checked() -> Self {
        Self::try_parse_checked_from(std::env::args_os())
            .unwrap_or_else(|error| crate::cli::main_guard::exit_on_clap_error(error))
    }

    /// Parse `argv` and apply the checks clap cannot express for global flags.
    ///
    /// Clap merges a global flag given before and after the subcommand into
    /// one value and checks conflicts only within one side, so `-q status -v`
    /// would otherwise be accepted with both set.
    pub fn try_parse_checked_from<I, T>(argv: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let cli = Self::try_parse_from(argv)?;
        if cli.global.quiet && cli.global.verbose > 0 {
            return Err(Self::command().error(
                ErrorKind::ArgumentConflict,
                "the argument '--quiet' cannot be used with '--verbose'",
            ));
        }
        Ok(cli)
    }
}

/// When to emit ANSI colour.
#[derive(ValueEnum, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ColorChoice {
    /// Colour a stream only when it is a terminal, TERM is not `dumb` and
    /// NO_COLOR is unset or empty
    #[default]
    Auto,
    /// Always colour, even when piped
    Always,
    /// Never colour
    Never,
}

/// Options shared by every command, accepted in any position.
#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
#[command(next_help_heading = "Options of verify, config and completions")]
pub struct GlobalArgs {
    /// Path to the configuration file (overrides binary-relative discovery)
    #[arg(short = 'c', long, global = true, value_name = "PATH", value_hint = ValueHint::FilePath)]
    pub config: Option<PathBuf>,

    /// More diagnostics on stderr: -v for debug, -vv for trace
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub verbose: u8,

    /// Print only errors and the final result
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// When to use colour
    #[arg(
        long,
        global = true,
        value_enum,
        value_name = "WHEN",
        default_value_t = ColorChoice::Auto
    )]
    pub color: ColorChoice,

    /// Use ASCII markers instead of Unicode symbols and box drawing
    #[arg(long, global = true)]
    pub ascii: bool,

    /// Print machine-readable JSON on stdout
    #[arg(long, global = true)]
    pub json: bool,

    /// Accepted for the window, which passes it; no command writes a log file
    #[arg(long, global = true)]
    pub no_log_file: bool,
}

/// The commands. The entry's verbs (`activate` to `refence`) are read by
/// the entry itself ([`nails_kexec::cli`]) before clap runs: clap lists them
/// for the help, the completions and the reference, and reaches one only for a
/// line the entry did not take, which then gets the entry's usage.
#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Enter the hidden system: check the decoy, then start the volume's kernel
    #[command(after_long_help = ACTIVATE_HELP)]
    Activate(ActivateArgs),
    /// The readiness report: activate's checks, entering nothing
    #[command(after_long_help = "\
EXAMPLES:
  sudo /mnt/data/nails check          Each check, its result and its fix")]
    Check,
    /// End the hidden session and power off
    #[command(after_long_help = "\
EXAMPLES:
  sudo /nails deactivate              In the hidden session: end it, power off")]
    Deactivate,
    /// Power off at once: unsaved work is lost
    #[command(after_long_help = "\
EXAMPLES:
  sudo /nails emergency               Power off now, no questions")]
    Emergency,
    /// Show the last entry and whether a kernel is loaded
    #[command(after_long_help = "\
EXAMPLES:
  sudo /mnt/data/nails status         On the decoy: how the last entry ended
  sudo /nails status                  In the hidden session: its network mode")]
    Status,
    /// Install the hidden system onto the volume
    #[command(after_long_help = INIT_HELP)]
    Init(InitArgs),
    /// In a hidden session: list the disks and whether each is open
    #[command(after_long_help = "\
EXAMPLES:
  sudo /nails media                   Each disk, its identity and whether it is open")]
    Media,
    /// In a hidden session: open the removable disk of this identity
    #[command(after_long_help = "\
EXAMPLES:
  sudo /nails unfence 8:16:42         Open the disk media lists as 8:16:42")]
    Unfence {
        /// The disk's identity as `media` prints it, `<major>:<minor>:<diskseq>`
        identity: String,
    },
    /// Power off on the chord or a lid's close (a unit of the hidden session)
    #[command(hide = true)]
    Listen,
    /// The guard `activate` starts (not by hand)
    #[command(hide = true)]
    Guard,
    /// Keep open only the disks that still hold (run by udev, not by hand)
    #[command(hide = true)]
    Refence,
    /// Check for known NAILS traces (evidence, not proof)
    Verify(VerifyArgs),
    /// Inspect and check the configuration file (nails.toml)
    #[command(
        subcommand,
        long_about = "Inspect, check and change the configuration file (nails.toml)"
    )]
    Config(ConfigCommand),
    /// Print a shell completion script on stdout (for `source <(...)`)
    Completions(CompletionsArgs),
    /// Serve a window on stdin and stdout (started for the window, not by hand)
    #[cfg(feature = "gui")]
    #[command(hide = true)]
    Helper(HelperArgs),
    /// Open the window, with the engine's root helper behind it
    ///
    /// Hidden from `--help`: it is typed from the line the docs and the
    /// refusals name.
    #[cfg(feature = "gui")]
    #[command(hide = true)]
    Gui,
}

const ACTIVATE_HELP: &str = "\
WHAT HAPPENS:
  activate runs again from a sealed copy of itself in RAM, checks the decoy
  and the volume, mutes the decoy kernel's crash stores, tries the volume's
  kernel and asks once. After `yes` the decoy shuts down and the volume's
  system starts: save your work first, what is not saved is lost. The hidden
  system's first process keeps the decoy's disks closed, and every ending
  powers off. docs/threat-model.md lists the residual channels.

EXAMPLES:
  sudo /mnt/data/nails activate              Enter the hidden system
  sudo /mnt/data/nails activate --kernel 6.18.2   Enter with this kernel release
  sudo /mnt/data/nails activate --cancel     Unload a kernel left loaded, power off at once";

/// `nails activate` arguments (read by the entry, listed here for the help)
#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivateArgs {
    /// Enter with this kernel release of the volume's system
    #[arg(long, value_name = "RELEASE", conflicts_with = "cancel")]
    pub kernel: Option<String>,
    /// Unload a kernel left loaded, which may hold the keys, and power off at
    /// once: asks first on a terminal, since unsaved work is lost
    #[arg(long)]
    pub cancel: bool,
}

const INIT_HELP: &str = "\
EXAMPLES:
  sudo /mnt/data/nails init /mnt/data/nixos#laptop   Install this NixOS configuration
  sudo /mnt/data/nails init --clone             Copy the running system
  sudo /mnt/data/nails init --clone --with /opt Copy it with /opt";

/// `nails init` arguments (read by the entry, listed here for the help)
#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct InitArgs {
    /// The NixOS configuration to install, `<flake directory>#<configuration>`
    #[arg(
        value_name = "FLAKE#CONFIGURATION",
        conflicts_with = "clone",
        required_unless_present = "clone"
    )]
    pub source: Option<String>,
    /// Copy the running system onto the volume instead
    #[arg(long)]
    pub clone: bool,
    /// A directory the copy adds: /opt, /usr/local or /var/lib/sss (repeat for
    /// more)
    #[arg(long, value_name = "DIRECTORY", requires = "clone")]
    pub with: Vec<std::path::PathBuf>,
}

/// `nails helper` arguments.
#[cfg(feature = "gui")]
#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct HelperArgs {
    /// Speak the window protocol on stdin and stdout (the only transport)
    #[arg(long, required = true)]
    pub stdio: bool,
}

/// `nails verify` arguments
#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
#[command(after_long_help = "\
EXAMPLES:
  nails verify                        Scan the live host for NAILS artifacts
  nails verify --deep                 Slower, more thorough scan
  nails verify --offline --root /mnt  Scan a mounted decoy image
  nails verify --offline --root /mnt --examiner --disk /dev/sdb
                                      Add the examiner's view of setup traces")]
pub struct VerifyArgs {
    /// Perform deep scan (slower, more thorough)
    #[arg(long)]
    pub deep: bool,

    /// Scan a decoy image or partition, mounted so that nothing can write to
    /// it (see `--root`), instead of the live host. Requires `--root`; live
    /// checks (processes, mounts, block devices) are skipped and every path is
    /// read from under the image root.
    #[arg(long, requires = "root")]
    pub offline: bool,

    /// Root of the mounted decoy image to scan in `--offline` mode: the
    /// decoy's root filesystem, with what its /etc/fstab mounts on the folders
    /// below it
    ///
    /// Mount them so that nothing can write to the disk: a plain `ro` mount
    /// can replay a journal onto it. A device that findmnt shows mounted
    /// already, as the decoy root is in a hidden session, is mounted again and
    /// that mount made read-only (`mount -o remount,bind,ro <mount>`), or
    /// mounted with `ro` where its filesystem is read-only already. Any other
    /// device is made read-only first (`blockdev --setro`), then mounted with
    /// `ro,noload` for ext4, `ro,rescue=nologreplay` and the `subvol=` of the
    /// system for btrfs, or `ro,norecovery` for XFS and f2fs. A path that does
    /// not exist, is not a folder or holds no etc folder is refused, since
    /// nothing would be scanned, and a place the decoy's fstab mounts or a
    /// login account's home that holds nothing under the root is listed as
    /// not checked, with how to mount it.
    #[arg(long, value_name = "MOUNT", value_hint = ValueHint::DirPath, requires = "offline")]
    pub root: Option<std::path::PathBuf>,

    /// Also report setup traces an examiner looks for (encryption headers,
    /// containers, crypttab, LVM archives, tooling and history), grouped by
    /// what they suggest. Reports only; changes nothing. Needs `--offline`.
    #[arg(long, requires = "offline")]
    pub examiner: bool,

    /// The raw disk or disk image behind `--root`, read-only, for the
    /// partition-level examiner checks (LUKS headers, random-looking space).
    #[arg(long, value_name = "DEVICE", value_hint = ValueHint::FilePath, requires = "examiner")]
    pub disk: Option<std::path::PathBuf>,
}

/// `nails config` commands
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
#[command(after_long_help = "\
EXAMPLES:
  nails config path                         Print the resolved config file path
  nails config show                         Print the effective configuration
  nails config show --example               Print a commented example config
  nails config validate ./nails.toml        Strictly check a config file
  nails config set persona.mode fresh-home  Change a key, keeping the comments
  nails config unset nixos_flake            Remove a key, so its default applies")]
pub enum ConfigCommand {
    /// Print the resolved configuration file path and whether it exists
    Path,
    /// Print the effective configuration and where each value comes from
    Show {
        /// Print a commented example configuration instead (not with --json)
        #[arg(long)]
        example: bool,

        /// Show the configuration with nixos_flake set to FLAKE_REF
        #[arg(
            long = "nixos-flake",
            value_name = "FLAKE_REF",
            conflicts_with = "example"
        )]
        nixos_flake: Option<String>,
    },
    /// Check a configuration file strictly (syntax, types, unknown keys)
    Validate {
        /// File to check (default: the resolved configuration file)
        #[arg(value_hint = ValueHint::FilePath)]
        path: Option<PathBuf>,
    },
    /// Set a key in the configuration file, keeping its comments and other keys
    #[command(after_long_help = CONFIG_SET_HELP)]
    Set {
        /// The key, as docs/configuration.md lists it (`persona.mode`)
        key: String,

        /// The value; a list such as `persona.mask_inherited` takes one per entry
        #[arg(required = true, num_args = 1.., value_name = "VALUE")]
        values: Vec<String>,
    },
    /// Remove keys from the configuration file, so their defaults apply
    #[command(after_long_help = CONFIG_SET_HELP)]
    Unset {
        /// The keys, as docs/configuration.md lists them
        #[arg(required = true, num_args = 1.., value_name = "KEY")]
        keys: Vec<String>,
    },
}

/// What `config set` and `config unset` change, shown under both.
const CONFIG_SET_HELP: &str = "\
WHAT IT CHANGES:
  The configuration beside the running nails on its hidden volume, or the
  file --config names there. Only the keys named change: the comments, the
  order and every other key stay as they were. The new file is checked as
  `config validate` checks one, and replaces the old one at once. Nothing is
  written when it is not valid, when the file lies on another volume, or when
  a link or another filesystem is on the way to it. A nails kept in a folder
  of its volume writes only once the file names that volume's mount point as
  hidden_volume_root, and no edit moves that key away. The entry (activate,
  check, deactivate, emergency, status, init) does not read this file: only
  `verify` and `config` do, so most keys, those of the soft-reboot engine,
  change nothing.

EXAMPLES:
  nails config set persona.mode fresh-home
  nails config set minimum_space_mb 2000
  nails config set persona.mask_inherited dropbox syncthing.service
  nails config unset persona.mode nixos_flake";

/// `nails completions` arguments
#[derive(Args, Debug, Clone, PartialEq, Eq)]
#[command(after_long_help = "\
EXAMPLES:
  source <(nails completions bash)    Load completions in the current shell
  nails completions zsh               Print the zsh completion script
  nails completions fish              Print the fish completion script

The script is written to stdout only; nothing is installed, so running this from
the hidden session leaves no completion file on the decoy.")]
pub struct CompletionsArgs {
    /// Shell to generate a completion script for
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_checked_from(std::iter::once("nails").chain(args.iter().copied()))
    }

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn exit_status_help_lists_every_code() {
        use crate::cli::output::ExitStatus;

        // Listing every variant here means adding one to the enum without a row in
        // the EXIT STATUS help table fails this test.
        let all = [
            ExitStatus::Ok,
            ExitStatus::Failed,
            ExitStatus::Usage,
            ExitStatus::Config,
            ExitStatus::PreflightRefused,
            ExitStatus::NeedsRoot,
            ExitStatus::InvalidState,
            ExitStatus::DegradedReboot,
            ExitStatus::Unsupported,
            ExitStatus::SuccessWithWarnings,
            ExitStatus::VerifyWarning,
            ExitStatus::VerifyCritical,
            ExitStatus::Cancelled,
        ];

        for status in all {
            let code = status.code().to_string();
            assert!(
                EXIT_STATUS_HELP
                    .lines()
                    .any(|line| line.trim_start().starts_with(&format!("{code} "))),
                "EXIT STATUS help is missing a row for exit code {code}"
            );
        }
    }

    #[test]
    fn internal_subcommands_are_hidden_from_help() {
        let command = Cli::command();
        for name in ["listen", "guard", "refence"] {
            let sub = command
                .get_subcommands()
                .find(|cmd| cmd.get_name() == name)
                .expect("the subcommand exists");
            assert!(sub.is_hide_set(), "{name} must be hidden from help");
        }
    }

    /// The soft-reboot commands left the binary with the soft-reboot entry.
    #[test]
    fn the_soft_reboot_commands_are_gone() {
        for name in [
            "recover",
            "rehearse",
            "discard",
            "watch",
            "sleep-guard",
            "transition",
            "guard-device",
        ] {
            assert!(parse(&[name]).is_err(), "{name}");
        }
    }

    /// Every verb the entry reads has its line in the help, so the help, the
    /// completions and the reference list them.
    #[test]
    fn every_entry_verb_has_a_subcommand() {
        let command = Cli::command();
        for name in [
            "activate",
            "check",
            "deactivate",
            "emergency",
            "status",
            "init",
            "media",
            "unfence",
            "listen",
            "guard",
            "refence",
        ] {
            assert!(
                command.get_subcommands().any(|cmd| cmd.get_name() == name),
                "{name}"
            );
        }
    }

    #[test]
    fn global_flags_are_accepted_before_and_after_the_subcommand() {
        for (before, after) in [
            (&["-q", "verify"][..], &["verify", "-q"][..]),
            (&["--json", "verify"][..], &["verify", "--json"][..]),
            (&["--ascii", "verify"][..], &["verify", "--ascii"][..]),
            (
                &["--color", "never", "verify"][..],
                &["verify", "--color", "never"][..],
            ),
            (
                &["-c", "/x.toml", "config", "path"][..],
                &["config", "path", "-c", "/x.toml"][..],
            ),
            (
                &["--json", "config", "path"][..],
                &["config", "path", "--json"][..],
            ),
        ] {
            let a = parse(before).unwrap().global;
            let b = parse(after).unwrap().global;
            assert_eq!(a, b, "{before:?} vs {after:?}");
            assert_ne!(a, GlobalArgs::default(), "{before:?}");
        }
    }

    #[test]
    fn verbose_and_quiet_are_mutually_exclusive_in_any_position() {
        for args in [
            &["-q", "-v", "verify"][..],
            &["-q", "verify", "-v"][..],
            &["verify", "-v", "-q"][..],
        ] {
            let error = parse(args).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{args:?}"
            );
        }
    }

    #[test]
    fn color_takes_only_known_values() {
        assert_eq!(
            parse(&["--color", "always", "verify"])
                .unwrap()
                .global
                .color,
            ColorChoice::Always
        );
        assert!(parse(&["--color", "sometimes", "verify"]).is_err());
    }

    /// No subcommand redeclares an output or verbosity option: those are global.
    #[test]
    fn subcommands_do_not_declare_output_options() {
        const GLOBAL_ONLY: [&str; 7] = [
            "json", "no_color", "plain", "verbose", "quiet", "color", "ascii",
        ];

        fn walk(command: &clap::Command, root: bool) {
            for arg in command.get_arguments() {
                if !root && !arg.is_global_set() {
                    assert!(
                        !GLOBAL_ONLY.contains(&arg.get_id().as_str()),
                        "{} declares {}",
                        command.get_name(),
                        arg.get_id()
                    );
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, false);
            }
        }

        walk(&Cli::command(), true);
    }
}
