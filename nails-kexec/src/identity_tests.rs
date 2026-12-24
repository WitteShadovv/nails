// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PERMANENT: &str = "52:54:00:12:34:56";
const CURRENT: &str = "02:5a:17:c4:09:3e";

/// A decoy (`here`, with its `sys` and `proc` below it) and a volume.
struct World {
    _dir: tempfile::TempDir,
    here: PathBuf,
    volume: PathBuf,
    /// What `ip` prints of every card.
    shown: Option<String>,
    /// The units that run.
    running: Vec<&'static str>,
}

fn put(root: &Path, path: &str, text: &str) {
    let at = root.join(path);
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    std::fs::write(at, text).unwrap();
}

fn get(root: &Path, path: &str) -> Option<String> {
    std::fs::read_to_string(root.join(path)).ok()
}

/// The card's line as `ip -o link show` prints it, with `end` after the
/// permanent address.
fn shown(permanent: &str, end: &str) -> String {
    format!(
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode \
         DEFAULT group default qlen 1000\\    link/ether {CURRENT} brd ff:ff:ff:ff:ff:ff \
         permaddr {permanent}{end}"
    )
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (here, volume) = (dir.path().join("here"), dir.path().join("volume"));
        std::fs::create_dir_all(&volume).unwrap();
        put(&here, "etc/hostname", "laptop\n");
        put(&here, "etc/machine-id", &format!("{ID}\n"));
        put(&here, "proc/sys/kernel/hostname", "laptop\n");
        put(&here, "proc/sys/net/ipv6/conf/default/use_tempaddr", "0\n");
        put(&here, "proc/sys/net/ipv6/conf/default/disable_ipv6", "0\n");
        put(&here, "sys/class/net/lo/address", "00:00:00:00:00:00\n");
        let world =
            Self { _dir: dir, here, volume, shown: Some(String::new()), running: Vec::new() };
        world.card(PERMANENT, "up");
        world
    }

    fn card(&self, address: &str, state: &str) {
        put(&self.here, "sys/class/net/eth0/address", &format!("{address}\n"));
        put(&self.here, "sys/class/net/eth0/ifindex", "2\n");
        put(&self.here, "sys/class/net/eth0/operstate", &format!("{state}\n"));
        put(&self.here, "sys/class/net/eth0/device/vendor", "0x8086\n");
    }

    /// The card with an address that is not its own.
    fn moved(&mut self) {
        self.card(CURRENT, "up");
        self.shown = Some(shown(PERMANENT, "\\    altname enp0s2\\    altname enx525400123456\n"));
    }

    fn plan(&self, start: &str) -> Result<Plan, Refusal> {
        let here = kernel::open_root(&self.here).unwrap();
        let root = kernel::open_root(&self.volume).unwrap();
        let now = Now {
            sys: &self.here.join("sys"),
            proc: &self.here.join("proc"),
            devices: &self.here.join("run/NetworkManager/devices"),
            ip: "/usr/bin/ip",
            link: &|_| self.shown.clone(),
            active: &|unit| self.running.iter().any(|name| unit == format!("{name}.service")),
        };
        plan(here.as_fd(), &now, root.as_fd(), start)
    }

    /// Plan and write, as an entry does; the notes.
    fn enter(&self, start: &str) -> Vec<String> {
        let plan = self.plan(start).unwrap();
        plan.write(kernel::open_root(&self.volume).unwrap().as_fd()).unwrap();
        plan.notes
    }

    /// A NixOS system in the volume, with `files` in its `etc`.
    fn profile(&self, files: &[(&str, &str)]) {
        put(&self.volume, "nix/store/x-system/etc/issue", "");
        for (path, text) in files {
            put(&self.volume, &format!("nix/store/x-system/etc/{path}"), text);
        }
        let profiles = self.volume.join("nix/var/nix/profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        symlink("/nix/store/x-system", profiles.join("system")).unwrap();
    }

    fn got(&self, path: &str) -> Option<String> {
        get(&self.volume, path)
    }
}

const COPY: &str = "/usr/lib/systemd/systemd";

#[test]
fn a_copy_gets_the_name_id_and_network_state_as_they_are_now() {
    let world = World::new();
    let secret = "var/lib/NetworkManager/secret_key";
    put(&world.volume, "etc/hostname", "old\n");
    put(&world.volume, secret, "old");
    put(&world.here, secret, "new");
    std::fs::set_permissions(world.here.join(secret), PermissionsExt::from_mode(0o600)).unwrap();
    put(&world.here, "var/lib/dhcpcd/duid", "00:01");
    put(&world.here, "etc/NetworkManager/conf.d/mac.conf", "[connection]\n");
    assert_eq!(world.enter(COPY), Vec::<String>::new());
    assert_eq!(world.got("etc/hostname").unwrap(), "laptop\n");
    assert_eq!(world.got("etc/machine-id").unwrap(), format!("{ID}\n"));
    assert_eq!(world.got(secret).unwrap(), "new");
    let mode = std::fs::metadata(world.volume.join(secret)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(world.got("var/lib/dhcpcd/duid").unwrap(), "00:01");
    assert!(world.got("etc/NetworkManager/conf.d/mac.conf").is_some());
    // NetworkManager's defaults come with its own files.
    assert!(world.got(DEFAULTS).is_none());
    assert!(world.got(SYSCTL).unwrap().contains("net.ipv6.conf.default.use_tempaddr = 0\n"));
    // The decoy changes its name later: the next entry follows.
    put(&world.here, "etc/hostname", "# mine\n\nrenamed\n");
    put(&world.here, "proc/sys/net/ipv6/conf/default/use_tempaddr", "2\n");
    world.enter(COPY);
    assert!(world.got(SYSCTL).unwrap().contains("net.ipv6.conf.default.use_tempaddr = 2\n"));
    assert_eq!(world.got("etc/hostname").unwrap(), "renamed\n");
}

#[test]
fn what_this_computer_no_longer_has_goes_and_the_sessions_own_stays() {
    let world = World::new();
    let (gone, own) = ("etc/iwd/gone.conf", "etc/iwd/own.conf");
    // Never started: everything there came with the copy.
    put(&world.volume, gone, "x");
    world.enter(COPY);
    assert!(world.got(gone).is_none());
    // Made in a session: no entry touches it.
    put(&world.volume, own, "x");
    put(&world.here, gone, "x");
    world.enter(COPY);
    assert!(world.got(gone).is_some() && world.got(own).is_some());
    std::fs::remove_file(world.here.join(gone)).unwrap();
    world.enter(COPY);
    assert!(world.got(gone).is_none() && world.got(own).is_some());
}

#[test]
fn links_are_read_masks_stay_and_directory_links_are_left_out() {
    let world = World::new();
    put(&world.here, "nix/store/a/10.network", "[Match]\n");
    std::fs::create_dir_all(world.here.join("etc/systemd/network")).unwrap();
    let dir = world.here.join("etc/systemd/network");
    symlink("/nix/store/a/10.network", dir.join("10.network")).unwrap();
    symlink("/nowhere", dir.join("dangling")).unwrap();
    symlink("/etc/systemd", dir.join("loop")).unwrap();
    world.enter(COPY);
    assert_eq!(world.got("etc/systemd/network/10.network").unwrap(), "[Match]\n");
    assert_eq!(std::fs::read_dir(world.volume.join("etc/systemd/network")).unwrap().count(), 1);
    // /dev/null itself, opened from the real root.
    let real = kernel::open_root(Path::new("/")).unwrap();
    assert_eq!(read(real.as_fd(), "dev/null").unwrap().unwrap().bytes, b"");
    assert!(read(real.as_fd(), "dev/zero").unwrap().is_none());
}

#[test]
fn an_address_set_by_hand_is_carried_and_a_cards_own_is_not() {
    let mut world = World::new();
    let rule = format!("{RULE_DIR}/{RULE}");
    world.enter(COPY);
    assert!(world.got(&rule).is_none());
    world.moved();
    world.enter(COPY);
    assert_eq!(
        world.got(&rule).unwrap(),
        format!(
            "ACTION==\"add\", SUBSYSTEM==\"net\", ATTR{{address}}==\"{PERMANENT}\", \
             RUN+=\"/usr/bin/ip link set dev $name address {CURRENT}\"\n"
        )
    );
    // Without other names, the address ends the line.
    let before = world.got(&rule);
    world.shown = Some(shown(PERMANENT, "\n"));
    world.enter(COPY);
    assert_eq!(world.got(&rule), before);
    // One that does not read refuses, never taken as the card's own.
    world.shown = Some(shown("52:54:00:12:34:5x", "\n"));
    assert_eq!(world.plan(COPY).unwrap_err().id, "identity");
    // Back to its own: the rule goes.
    world.card(PERMANENT, "up");
    world.shown = Some(String::new());
    world.enter(COPY);
    assert!(world.got(&rule).is_none());
    // ip does not answer: refused, never taken as the card's own.
    world.shown = None;
    assert_eq!(world.plan(COPY).unwrap_err().id, "identity");
}

#[test]
fn network_managers_choice_of_address_is_left_to_its_policy() {
    let mut world = World::new();
    world.moved();
    let rule = format!("{RULE_DIR}/{RULE}");
    let carried = |world: &World| {
        world.enter(COPY);
        world.got(&rule).is_some()
    };
    put(&world.here, "run/NetworkManager/devices/2", "[device]\nmanaged=true\n");
    assert!(carried(&world));
    let conf = "etc/NetworkManager/NetworkManager.conf";
    for (text, carries) in [
        ("[connection]\nethernet.cloned-mac-address=stable\n", false),
        ("[connection]\nethernet.cloned-mac-address = preserve\n", true),
        ("[connection]\n#ethernet.cloned-mac-address=random\n", true),
        ("[connection]\nwifi.cloned-mac-address=random\n", true),
    ] {
        put(&world.here, conf, text);
        assert_eq!(carried(&world), carries, "{text}");
    }
    // A profile's own setting.
    put(&world.here, &format!("{NM_PROFILES}/a"), "[ethernet]\ncloned-mac-address=random\n");
    assert!(!carried(&world));
    // Not NetworkManager's card: its settings say nothing of it.
    put(&world.here, "run/NetworkManager/devices/2", "[device]\nmanaged=false\n");
    assert!(carried(&world));
    // Down, the address may be that of a scan.
    std::fs::remove_file(world.here.join(format!("{NM_PROFILES}/a"))).unwrap();
    put(&world.here, "run/NetworkManager/devices/2", "[device]\nmanaged=true\n");
    world.card(CURRENT, "down");
    assert!(!carried(&world));
}

#[test]
fn a_nixos_system_gets_plain_files_where_it_makes_none() {
    let mut world = World::new();
    world.moved();
    world.running = vec!["NetworkManager"];
    world.profile(&[
        ("systemd/system/multi-user.target.wants/NetworkManager.service", ""),
        ("systemd/network/99-default.link", "x"),
        ("systemd/network/10-same.link", "same"),
    ]);
    put(&world.here, "etc/systemd/network/10-same.link", "same");
    put(&world.here, "etc/NetworkManager/NetworkManager.conf", "[main]\nplugins=ifupdown\n");
    put(&world.here, "etc/NetworkManager/conf.d/a.conf", "[main]\ndns=none\n");
    assert_eq!(world.enter(PROFILE_INIT), Vec::<String>::new());
    assert_eq!(world.got("etc/hostname").unwrap(), "laptop\n");
    // Its own file stays its own, and the decoy's programs' settings that
    // would break it do not come.
    assert!(world.got("etc/systemd/network/10-same.link").is_none());
    assert!(world.got("etc/NetworkManager/conf.d/a.conf").is_none());
    assert!(!world.got(DEFAULTS).unwrap().contains("plugins"));
    assert_eq!(
        world.got(SYSCTL).unwrap(),
        "net.ipv6.conf.all.disable_ipv6 = 0\nnet.ipv6.conf.default.disable_ipv6 = 0\n\
         net.ipv6.conf.all.use_tempaddr = 0\nnet.ipv6.conf.default.use_tempaddr = 0\n"
    );
    let rule = world.got(&format!("{PROFILE_RULE_DIR}/{RULE}")).unwrap();
    assert!(rule.contains("/run/current-system/sw/bin/ip link set dev $name address 02:"));
    assert!(rule.contains("net/ipv6/conf/$name/use_tempaddr=0"));
}

#[test]
fn a_nixos_system_that_differs_is_named() {
    let mut world = World::new();
    world.running = vec!["NetworkManager"];
    world.profile(&[
        ("systemd/system/multi-user.target.wants/dhcpcd.service", ""),
        ("systemd/network/10-a.link", "its"),
        ("systemd/network/10-b.link", "its"),
    ]);
    put(&world.here, "etc/systemd/network/10-a.link", "ours");
    let notes = world.enter(PROFILE_INIT);
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].contains("etc/systemd/network/10-a.link, etc/systemd/network/10-b.link."));
    assert!(notes[1].contains("here NetworkManager, there dhcpcd."), "{notes:?}");
}

#[test]
fn a_program_runs_where_it_has_a_control_group() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("system.slice/iwd.service")).unwrap();
    assert!(runs(dir.path(), "iwd.service"));
    assert!(!runs(dir.path(), "dhcpcd.service"));
}

#[test]
fn a_nixos_system_with_a_name_of_its_own_refuses() {
    for name in ["hostname", "machine-id"] {
        let world = World::new();
        world.profile(&[(name, "nixos\n")]);
        let refused = world.plan(PROFILE_INIT).unwrap_err();
        assert_eq!(refused.id, "identity", "{name}");
        assert!(refused.text.contains("identity own"));
        assert!(world.got("etc/hostname").is_none());
    }
}

#[test]
fn an_identity_of_its_own_keeps_nothing_made_here() {
    let mut world = World::new();
    world.moved();
    world.profile(&[]);
    put(&world.here, NM_CONF, "[connection]\n");
    world.enter(PROFILE_INIT);
    let made = [format!("{PROFILE_RULE_DIR}/{RULE}"), DEFAULTS.to_string(), SYSCTL.to_string()];
    assert!(made.iter().all(|path| world.got(path).is_some()));
    let root = kernel::open_root(&world.volume).unwrap();
    let plan = own(root.as_fd()).unwrap();
    assert_eq!(plan.notes, [OWN_NOTE]);
    plan.write(root.as_fd()).unwrap();
    assert!(made.iter().all(|path| world.got(path).is_none()));
}

#[test]
fn the_defaults_keep_network_managers_order() {
    let weak = "[main]\ndhcp=internal\n[connection]\nwifi.cloned-mac-address=stable\n\
                [connection-a]\nipv6.ip6-privacy=0\nmatch-device=type:wifi\n";
    let strong = "# c\n[device]\nwifi.backend=iwd\nwifi.scan-rand-mac-address=no\n\
                  [connection-b]\nipv6.ip6-privacy=2\n[connection-a]\nipv6.ip6-privacy = 1\n";
    assert_eq!(
        defaults(&[weak.into(), strong.into()]),
        "[connection-b]\nipv6.ip6-privacy=2\n\
         [connection-a]\nmatch-device=type:wifi\nipv6.ip6-privacy=1\n\
         [device-plain]\nwifi.scan-rand-mac-address=no\n\
         [connection-plain]\nwifi.cloned-mac-address=stable\n\
         [connection-network]\nethernet.cloned-mac-address=preserve\n\
         wifi.cloned-mac-address=preserve\n\
         [device-network]\nwifi.scan-rand-mac-address=yes\n"
    );
}

#[test]
fn names_and_ids_that_do_not_read_refuse() {
    assert_eq!(host_name("", "kernel\n").as_deref(), Some("kernel"));
    assert_eq!(host_name("a b\n", "kernel"), None);
    assert_eq!(host_name("", "(none)"), None);
    assert_eq!(host_name(&"x".repeat(65), "k"), None);
    for bad in ["", "uninitialized", &ID[1..], &ID.to_uppercase()] {
        assert_eq!(machine_id(bad), None, "{bad}");
    }
    let world = World::new();
    put(&world.here, "etc/machine-id", "uninitialized\n");
    assert_eq!(world.plan(COPY).unwrap_err().id, "identity");
    put(&world.here, "run/machine-id", ID);
    world.enter(COPY);
    assert_eq!(world.got("etc/machine-id").unwrap(), format!("{ID}\n"));
}

#[test]
fn a_volume_that_leads_elsewhere_refuses_and_nothing_is_put_there() {
    let world = World::new();
    let outside = world.volume.with_file_name("outside");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, world.volume.join("etc")).unwrap();
    let plan = world.plan(COPY).unwrap();
    let root = kernel::open_root(&world.volume).unwrap();
    assert_eq!(plan.write(root.as_fd()).unwrap_err().id, "identity");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn a_second_entry_with_nothing_new_rewrites_no_setting() {
    use std::os::unix::fs::MetadataExt;
    let world = World::new();
    world.enter(COPY);
    let inode = || std::fs::metadata(world.volume.join("etc/hostname")).unwrap().ino();
    let first = inode();
    world.enter(COPY);
    assert_eq!(inode(), first);
}
