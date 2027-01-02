# Everything you lose

This is every loss that we know. Read part one before you put real files in here. It takes about seven minutes. Part two is for some, for example with Tor or a VPN.

## Part one, for everybody

### Who can open your files

- If somebody has already changed your normal system, for example with a program that reads along, the hidden session is not safe either. It is the same Linux. Tails starts one of its own from a stick and is better there.
- Whoever has your five words has your files. Take one of the first sets that the setup draws. The nicest of a hundred are easier to guess.
- If somebody forces you to tell the five words, they have your files too. No other words open something harmless in their place.
- A bad program that you run in the hidden session gets the key of your files and the login of your storage place. It can read and delete them later too, from anywhere. New words and a new storage place end that, see [NEW-WORDS.md](NEW-WORDS.md).
- If you sign in to the sync of your browser, or to any account that you also use in your normal system, the pages of the session go there too.
- Some programs that your normal system starts by itself, like KDE Connect, see your hidden files too. Others can see by such programs that the laptop is on.
- When somebody comes, hold the power button until the screen is dark. After a short press the desktop only asks, with your files behind the question.
- Memory keeps what was in it for some seconds after the laptop is off, and longer when it is very cold. So stay with the laptop for a minute. "Power off" empties the memory, but some names and letters can stay. When you hold the button, pull the plug or the battery runs empty, nothing is emptied. So use "Power off" when you can.
- Two of the three people who sign our program, or somebody who steals two of their keys, can send a bad one to everybody, and nobody sees it.
- An old version of the program stays genuine, and somebody who blocks the newer ones can give it to you. When its date is older than last time, or our screen warns you after 90 days, don't type your words. Switch off and try another Wi-Fi.

### What stays on this laptop

- Secret files that are on this laptop already stay on its disk, also when you copy them into the hidden session. Delete them in your normal system and empty its bin. Even then a search of the whole disk can perhaps find them.
- The log of your normal system says that you became administrator shortly before you switched off, also when you only look around. No address and no hidden file stands there. The history of your terminal keeps `sudo -i` too. Whoever reads that can count such days. So on some other days type `sudo -i` and `sh` as well and then switch off.
- On every Linux but NixOS the disk keeps when each program was last read, at most once a day. Our lines read rare ones, so whoever can open your disk sees the day and time when you last began a session. [LAPTOP.md](LAPTOP.md) says how somebody who knows Linux switches that off.
- Your browser writes the names of our pages to the disk when you read them on this laptop. A search of the whole disk can perhaps find them even after you delete the history.
- The drive counts its hours and its starts, also in the hidden session. Somebody who compares that with the log of your normal system sees that hours are missing, and no program can stop that. Some laptops even write down the time of every start and power-off, like [ThinkPads and probably many from Dell](#with-a-thinkpad-or-a-dell). Look before you begin, and take another laptop when this can harm you.
- When memory is short your normal system can move a part of it to the disk (swap), as Ubuntu does, and the lines and our program with it. The same happens when the laptop sleeps to disk (hibernates) before "Power off". So close big programs before you begin.
- A mistake in the three lines can leave them or our first file on the disk, or start a false file. Compare each line before you press Enter.

### What others see

- At every session your router, the Wi-Fi and your internet provider see `nails.run`, `start.nails.run`, GitHub and GitLab, so they know when you use this. GitHub, GitLab, Cloudflare in front of GitLab and we ourselves see it too, with your internet address.
- Without Tor your router and your provider also see another website of ours, your storage company and which websites you open, and all of these see your own internet address. They do not see your words or your files. Tor is off until you choose it, Tails always uses it.
- Your storage company can keep a calendar of your sessions. BorgBase writes down the time and most of your internet address, and gives out what it has when a court orders it. Tor hides the address but not the times.
- Two websites of ours know the way from your words to your files. Whoever runs one or breaks into it sees which sessions had the same words and from which internet address they came. They do not see the words, the files or your storage place.
- Somebody who watches sees the laptop come back after "Power off" and ask for five words. The paper with the three lines shows that you use this too.
- When you link Signal, WhatsApp or Telegram in the hidden session, whoever opens your phone sees this laptop there and the day of its last use.
- The storage company writes to your mailbox, so don't have that mailbox on your phone or in your normal system.
- In countries that block or forbid a VPN, like China, Russia and Myanmar, it can bring you into danger, and so can Tor. Where Tor is watched or forbidden the try alone can harm you.

If the police or a state could search your laptop in a lab, read the first group of part two as well. It takes four minutes more.

### How you can lose files

- If you lose the five words, the files are gone. Nobody can help you.
- Nothing is saved until the setup says "Done". If you stop before that, the words on your paper are worth nothing.
- Without internet there are no hidden files in that session. When it is gone at the end or you hold the power button, you lose what you wrote after the last save. After "Power off" you can't choose another Wi-Fi, only plug in a cable.
- After "Power off" a program has half a minute to end, and what it had not written down by then is lost. Your files are only saved after that, so don't hold the power button while "Closing your programs" stands there.
- Only your home comes back, without its folder `.cache`, where programs keep only copies. What you change outside of it is forgotten, like settings in `/etc` or a VPN or Wi-Fi for the whole laptop.
- Only the date shows that a save is an old one, so look at it every time. If you go on with an old one, your next save takes the place of the newer files.
- A file that you delete stays in the older saves for several weeks, and longer when you use this rarely.
- BorgBase deletes the files of a free account when nothing was saved for a year and nobody logged in for several months. It warns you in your mailbox, but you only open that in a hidden session. So save at least twice a year.
- When the storage company loses a piece of a file, that file is gone, or a whole folder when the piece held its list. A second storage place helps, see [NEW-WORDS.md](NEW-WORDS.md).
- When both of our websites lose the way to your files, you log in at the storage company on another device and look up the address of your place. Our page shows the password for that but not your mail address, so write it below your five words. Keep the mailbox too.
- When all places of our program are gone for good, you have to find a new address and type one more line every session. The program can't tell you that any more, so read "Another address" in [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md) now.

### What is different

- Everything has to fit into memory. The hidden home gets up to 45 % of it, about 3.4 GB on a laptop with 8 GB.
- A file over 1 MB comes only when you open it. Without internet it gives an error after 20 to 40 seconds. If you want one offline, copy it in the same folder before and open the copy.
- A program that you install in the hidden session is gone when you switch off. Install it in your normal system before, for all users.
- There is no sleep. In a bag the laptop stays on, gets hot and empties the battery, also with its lid closed and when our page waits for your words. So switch it off first.
- A locked USB stick does not open, and an ordinary one can only be read.

## Part two, for some

Tap what fits you and leave out the rest. Best read it together with somebody who knows Linux.

- [When a state or a police lab could look for you](#when-a-state-or-a-police-lab-could-look-for-you)
- [With a ThinkPad or a Dell](#with-a-thinkpad-or-a-dell)
- [With Tor](#with-tor)
- [With a VPN or a proxy](#with-a-vpn-or-a-proxy)
- [With a keyboard that learns, or programs that write down what you do](#with-a-keyboard-that-learns-or-programs-that-write-down-what-you-do)
- [With a backup, a file sync, KDE Connect, ssh or other services](#with-a-backup-a-file-sync-kde-connect-ssh-or-other-services)
- [With a second storage place, or a new one](#with-a-second-storage-place-or-a-new-one)
- [With big files, many photos or little memory](#with-big-files-many-photos-or-little-memory)
- [With GNOME (the desktop of Ubuntu) or KDE](#with-gnome-the-desktop-of-ubuntu-or-kde)
- [With programs that you install yourself](#with-programs-that-you-install-yourself)
- [On another laptop, or after you change your login password](#on-another-laptop-or-after-you-change-your-login-password)
- [With virtual machines or containers](#with-virtual-machines-or-containers)
- [With NixOS](#with-nixos)
- [With Fedora, or a screen that is built in on its side](#with-fedora-or-a-screen-that-is-built-in-on-its-side)
- [With Ubuntu](#with-ubuntu)
- [With other disks, memory cards or a network drive](#with-other-disks-memory-cards-or-a-network-drive)
- [With Bluetooth, a fingerprint reader or a Thunderbolt dock](#with-bluetooth-a-fingerprint-reader-or-a-thunderbolt-dock)
- [With a printer, or a login from a company or a university](#with-a-printer-or-a-login-from-a-company-or-a-university)
- [With sudo in the hidden session](#with-sudo-in-the-hidden-session)
- [When a public line goes wrong](#when-a-public-line-goes-wrong)
- [When a save, the storage company or the clock goes wrong](#when-a-save-the-storage-company-or-the-clock-goes-wrong)
- [When our websites or the places of our program are away](#when-our-websites-or-the-places-of-our-program-are-away)
- [When you want an older file back](#when-you-want-an-older-file-back)

### When a state or a police lab could look for you

- The log of your normal system also says that a terminal used some more memory and processor time before you switched off. It can show that about 120 kB came from the internet then. That log and the history of root can keep the word `sh`. No address, no hidden file and no program of ours stands there.
- The normal system notes the charge of the battery every few minutes and keeps that for a week. After a session on the battery there is less in it than before the power-off. Keep the laptop on the cable.
- When you hold the power button or the battery runs empty, the drive counts a hard power-off, but the log of your normal system says that all went well.
- The security chip (TPM) counts how long the laptop was on in all, and everybody who starts a Linux from a stick can read that number. A disk with a SATA plug keeps a list of its temperature for the last hours. Both can show that the laptop was on when its log says it was off.
- After "Saved" the laptop writes zeros over its memory. When that is not done after a minute it goes off all the same. Some names can stay, like that of a file or of your storage place, and a few letters of something else. On a Linux that starts with `cgroup_disable=memory` your five words can stay too. So can what a program holds that does not end, and the memory of a graphics card, which on many laptops is a part of the normal memory. Some MB of what you copied last from a memory card in a built-in slot can stay too.
- Two websites of ours know the way from your words to your files. Whoever runs one of them or breaks into it sees which internet address asks for which name and when. Our program there writes none of it down, but you can't check that.
- At BorgBase each storage place has a name of its own in its address. Without Tor your router and your provider see that name at every session, at home and on the road, and can tie it to you.
- A stranger who buys the name of one of our places after it ran out sees the internet address of everybody who starts this.
- Whoever gets the list of one of these two websites or a copy of it can try out words at home, against everybody with the same login name at once. Five drawn words are made to hold against that. The list has no dates, but the daily copies that a web host makes can show on which day a name came.
- You get the newest program of three places. Somebody who wants to give you an old one has to hold one place and block the two others. Then you read "Only 1 of 3 places had this program" and that it may be an old one. Who holds two and blocks the third is only told by the number, "Only 2 of 3 places had this program", and it looks the same when a place is away for a day. Who holds all three gets not even that.
- The first three keys for our program stay good for ever, also when other people with other keys have taken their place. So whoever holds or steals two of them can always send a bad program to everybody, and nobody sees it.
- Our program can only tell that you had a newer one before when your files are there. By then the old one has had your words.
- The new kind of signature is young. If somebody finds a way to forge it, or if a Linux takes it out one day, everybody needs a new first file and new public lines. No later program can repair that, because the first file never changes.
- On a Linux with OpenSSH 10.0 to 10.5, like Debian 13 and Ubuntu 26.04, `openssl` checks this signature. Such a Linux never learns from an update that somebody can forge it, so then only new public lines help there.
- The signature of the program and the locks of your files are made to hold against quantum computers. The connections and your own Linux are not everywhere. Such a computer does not exist yet, but somebody can record your connections now and open them later. Your files stay locked even then, but the recording shows which public links you fetched.
- When your storage company only takes connections of the old kind, your login there stands in such a recording too, and with it somebody can delete your files. The last page of the setup tells you when that is so. Some companies offer a login that can add files and not delete them. With that nobody can delete them. Our program works with it, but the old saves stay there, it tells you so again and again, and `empty` can't delete the old files.
- Once such computers exist, somebody in your internet can pretend to be your storage company and get your login, until all websites have certificates of a new kind. Nobody can start a false program that way or read your files.

### With a ThinkPad or a Dell

- On a ThinkPad you find the list of all starts and power-offs with F1 at the start, under Main and BIOS Event log. When you empty it, that is written down as well. Many from Dell probably have such a list too. We read this in the pages of the makers and have not seen it ourselves.

### With Tor

It is off until you choose it on the page with the words. Then this is lost or not solved:

- The public lines ask in the open. So your router and your provider see `nails.run`, `start.nails.run`, GitHub and GitLab at every session all the same. Right after that they see that this laptop uses Tor, how long and how much. So they know the days of your sessions.
- In a country that watches or forbids Tor the try alone can harm you.
- Somebody who sees your line and also your storage company or a website can compare the times. When few people use this, one to three sessions are enough to know that it is you. Tor only hides you from each of them alone.
- One session without Tor shows your storage company where you are, for all the others too. Our page asks you when you forget it, but only when you made the setup or the new words in a session with Tor. When no link knows the way and you type the address of your storage place yourself, the page asks everybody. Whoever runs a Wi-Fi can block Tor so that you give up.
- When you forget Tor, both websites that know the way to your files are asked in the open before our page can ask you. They see your internet address and the name that your words make. They do not see your words, your files or your storage company. Also when you remember it, one of them lies on the same computer as the program, which was fetched in the open some minutes before.
- Each session takes other computers of Tor. If one in a hundred of them belongs to somebody bad, then after a hundred sessions 63 of 100 people have begun at such a one at least once. It sees your internet address then, but not where you go.
- The services of your normal system speak in the open like on every day, for example the time, a sync or a VPN. Only the names that they look up go through Tor, together with yours. So the last computer of Tor sees them side by side, for example the name of your own server at home and the one of your storage company. Switch off such a sync before you begin.
- A proxy that runs as a service of your normal system (sing-box, v2ray, privoxy) goes around Tor. When your Linux or your browser is set to use it (`http_proxy`), your pages and the setup go through it and not through Tor. Take that setting away first.
- With full rights a program can go around Tor. `sudo` alone does not do that. A service that you start yourself (`systemd-run`), an emptied firewall (`nft flush ruleset`) and programs that build their own network packets do.
- With a VPN of your normal system Tor goes through the VPN. When the VPN ends in the middle, Tor goes on without it and your provider sees that you use it. When you start or restart a VPN of `wg-quick` in the middle, nothing opens any more until the next session.
- What you print goes to a printer of your network in the open, and so does the question for a name that ends in `.local`.
- A virtual machine with a bridge to your cable speaks in the open. Other virtual machines and containers that a service of the system runs have no internet.
- A website can know your ordinary browser again by its looks, also through Tor. Tor Browser hides that better. And whoever you log in to knows who you are.
- When your Linux checks the signatures of names (`DNSSEC=yes`), it does not do that in this session.
- A program that brings a Tor of its own, like OnionShare, does not work in a session with Tor. Only Tor Browser takes ours, and addresses that end in `.onion` open only there. On some desktops it does not know that and wants to connect by itself. Then start it in a terminal with `TOR_PROVIDER=none` before its name.
- Everything that you start goes through Tor or nowhere. So most video calls, online games and `ping` do not work, nor does a Wi-Fi that has only the new kind of internet addresses (IPv6), nor other devices of your own network, like the page of the router.
- Tor is slow. 20 small files are there about 15 seconds after the words in place of 4, and with 60 MB it is about 50 in place of 9. The last save of 1 GB took 6 to 10 minutes in place of 3 and a half, and a photo of 10 MB opened after 6 seconds in place of 1. With two storage places the second one misses your newest files more often, because it only gets a quarter of an hour in each save.
- On a weak Wi-Fi Tor can need some minutes to begin. Then the page says that it does not answer. Press Enter there to try again.
- Some websites refuse Tor or ask for a puzzle each time. In one count it was every fourth of the big ones. Banks and shops can lock an account when you come from another country every day.
- When your Linux got a new kernel and did not restart since then, the part that sends everything through Tor can be missing. Then the page says that Tor does not answer. Restart once before you begin.
- Tor comes only from the three places of the program. When all are gone and you start from another address or from a stick, there is no Tor.

### With a VPN or a proxy

- Many VPN and proxy programs write every address into the log on the disk, for example sing-box, v2ray and mihomo with their usual settings. Then `nails.run` stands there. Switch their log off before you begin (`"log": {"disabled": true}` for sing-box, `log-level: silent` for mihomo, `"access": "none"` for v2ray and Xray).
- A VPN has to be on every day, also when you don't use this. Otherwise it shows the days of your sessions by itself.
- With a VPN your router and your provider only see the VPN. The VPN company then sees all those names and when you use them. It can promise to keep no list, but you can't check that.
- A VPN does not make you nameless. Your storage account and every login in the browser still say who you are.
- Our program waits for the VPN only when it was on while you typed the lines. It finds one that takes all your traffic through a network device of its own, like WireGuard and OpenVPN do. It does not find a proxy or an IPsec VPN without such a device, and it only looks at the older kind of internet address (IPv4).
- When the VPN ends in the middle of a session, only our saves stop. Your browser and all other programs go on without it, and so does a big file that you open. A save that runs in that moment can go on for up to three seconds. The kill switch that many VPN programs have can close these gaps.
- When the name server of the VPN gives no good answer, our program that saves asks the one of your router. Then your router and your provider see the name of your storage company all the same. For a VPN of NetworkManager type this once in your normal system, with the name that `nmcli con` shows: `nmcli con modify NAME ipv4.dns-priority -50`
- A VPN whose password only your desktop knows can't come before you log in. Then you read "Your VPN is not there" at every session. You can choose "Go on without it", but then your files come without the VPN.
- A proxy only counts when your Linux sets it for everybody (`networking.proxy`) or when you type `export https_proxy=ADDRESS` after `sh`. The settings of root for `curl` (`.curlrc`) never count.

### With a keyboard that learns, or programs that write down what you do

- A keyboard helper that learns your words, like ibus-typing-booster, keeps every word of the lines with its time, and `export HISTFILE=` does not help against that. Switch to a plain keyboard before you type them.
- When a program on your laptop keeps a list of all that runs (`atop`, process accounting, a rule of `auditd` for `execve`), of the names that it looks up (AdGuard Home, Pi-hole) or of what you allowed (OpenSnitch), our start stands in it. When `sudo` is set to record terminals (`log_output`), the whole lines do. Switch such records off some days before you begin.
- Programs that write down the numbers of the drive or the network (smartd, sysstat, vnstat) keep them with their times. Take them out of your normal system when you don't need them.
- When your Linux checks names itself (`DNSSEC=yes`), a Wi-Fi that gives false answers can bring the name `nails.run` into your log.

### With a backup, a file sync, KDE Connect, ssh or other services

- Every service of your normal system runs in the hidden session too, like a VPN or a file sync, and most stay until the last save is done. So others can see that the laptop is on, for example the other devices of a sync, a monitoring program or somebody who logs in over ssh. A program that shows the services of the laptop to others (node exporter, netdata) shows the names of ours too.
- A program that your normal system starts as a part of your own login (`systemd.user.services`, or by itself like KDE Connect) sees all your hidden files and has the internet. Switch such a sync off first.
- Never bring the settings of a backup or a sync along from your normal system. It would begin in the hidden desktop too. In our test the backup of Ubuntu wrote a hidden file to the place of the normal backup that way.
- A service whose settings bind a folder of the home to another place (`BindPaths`) sees that folder of the hidden home.
- All other services see your normal home and not the hidden one, and they can only read it. A sync that keeps its notes in the home stops with an error.
- No service can read the log of the session, so `fail2ban` for example stops nobody. A service that mounts a folder for the others or makes a network for them (`ip netns`) does not work either.
- Timers rest, also your own ones, and so do `cron`, `rsyslog` and `auditd`.

### With a second storage place, or a new one

- When one of your two storage places spoils a small file, the other one brings it and the next save repairs the first. If that does not work, the last page says so. A spoilt big file gives an error when you open it, and no page says why. When your second place still has it, the typed lines at the end of this page bring it from there.
- When one of your two storage places was not reached at the end of a session, both have to be there once in the next one. Until then a big file lies at only one of them.
- When the place with your newest files does not answer and you go on all the same, your next save counts as the newest one. What lay only there stays in an old save, for about an hour when it is of the same day, else for some days or weeks. New words in a later session leave it behind, and `empty` deletes it. No button of ours brings it back, only the typed lines at the end of this page.
- A slow second place can miss your newest files for some sessions. It gets a quarter of an hour in each save, and at the end you can switch off as soon as one place has everything. Until it has caught up the program says "Only in one of your two places".
- When you put another company in the place of your second one, the files at the old one stay there until you delete them. Your words still open them.
- When your addresses are long or when you took another second place, the way to your files lies at each of our two websites in several pieces. The website sees that the same computer asks for all of them.
- Whoever runs both of these websites can hold back your newest change of a place. Then your saves go to the place that you replaced, and no page tells you.
- An ordinary cloud (WebDAV) as your second storage place is new. No company was tried yet, only servers of the same kind on our own computers. Your five words then also open everything else in that cloud account. So take a new one that has nothing else in it, and never sync it on this laptop, else its app writes our folder to your disk.
- Many clouds keep deleted files in a bin for some weeks. Until you empty it, your old saves can need room there and your old words can still open them. When the line breaks, halves of files can need room there for an hour or two.
- After about ten wrong passwords a Nextcloud says no to the right one too for a while. Read, not tried: Koofr does so for an hour, and the free accounts of pCloud and Infomaniak have no WebDAV.

### With big files, many photos or little memory

- Big is a file over 1 MB, and in hidden folders one over 50 MB.
- New big files take long to go. 1 GB needs about 14 minutes with 10 Mbit a second. No other save begins meanwhile, and the screen does not say so. The letter that you write in that time goes with the save after it.
- When you open a folder with photos or films, the file manager gets every big one of them whole to make its small picture, and again in each session. A hundred photos of 5 MB are 7 minutes with 10 Mbit a second. Switch the small pictures off in its settings when your internet is slow or paid by the amount.
- A program that opens a big file to change it brings all of it into memory. So does a copy. A new name doesn't.
- If you have more big files than memory, they have to stay online. When they can't one time, our screen says so and you can try again.
- When the program that shows the big files ends by a fault, they don't open until the next session. They are saved all the same.
- The storage company sees during the session when you open a big file and how much of it you read.
- There is no swap on a disk. What does not fit is pressed together in memory, but not on a Linux that starts with `cgroup_disable=memory`. At least 1.5 GB of memory stay for the programs that run. The home gets up to 45 % of the memory and what you change outside of it up to 35 %, and both get less on a laptop with less than 8 GB. When your normal system keeps `/tmp` in memory (`boot.tmp.useTmpfs`), that comes on top.
- Every save reads all files in memory again. With 3 GB that takes 6 to 9 seconds every five minutes. What waits online is not read again.

### With GNOME (the desktop of Ubuntu) or KDE

- After a short press on the power button GNOME goes on by itself after a minute and saves. KDE waits for your click. On the locked screen of GNOME a short press does nothing.
- The search finds your hidden files only by their names and not by the words in them. The music program of GNOME stays empty.

### With programs that you install yourself

- `flatpak --user` and `nix profile` put a program into the normal home, where the hidden session does not find it. When your login shell comes from there or from Homebrew, the hidden session has `sh` in its place.
- For a program that the normal system must not know, write the usual command into a file `programs` in the hidden home and type `sh programs` every session.
- New versions of your Linux belong into the normal system too. GNOME and KDE don't look for them in the hidden session.
- The caches of Flatpak and snap programs are not saved, and neither is the folder `.cache`. Programs keep only copies there.

### On another laptop, or after you change your login password

- On a laptop with another login name the five words need the old login name too. Choose "Another login name" after the first try, every time. That laptop has to run a Linux that this program knows.
- Two laptops with the same words at the same time can harm each other's saves.
- When another laptop has an older Firefox or Thunderbird than the one that you used last, it does not take your hidden profile and offers an empty one. The old one stays in your home. Bring both laptops to the same version first.
- The hidden desktop keeps the passwords of your programs locked with the login password that you had when it first kept one. After you change that in your normal system, or on a laptop with another one, it asks for the old password at each login. Type it, then give it the new one in Seahorse (GNOME) or KWallet (KDE).

### With virtual machines or containers

- The machines of `virt-manager` in `/var/lib/libvirt` and the volumes of Docker lie outside of your home, so what you change there is forgotten.
- No container of Docker starts when it runs as a service of the system. Those of Incus and LXC without root rights should not start either, but we did not try them.
- A machine of `virt-manager` that starts by itself brings its whole disk into memory and can fill it, so switch that off first.
- The disk of a virtual machine in your home takes its full size in memory when you start it, with all the empty room in it.
- With podman, distrobox or Docker without root in the hidden home all files come before the login, also the big ones. In a session where big files are online such programs can't make containers in the home.
- At every start and at the end all files in your home become your own. Containers that keep files of other users there, like a database in podman, can break by that.

### With NixOS

- When your normal system keeps `/home` or folders in it at another place (impermanence), they are missing below "Normal files". You find them at their real place, for example `/persist/home`.
- home-manager as a part of NixOS stops with an error in the hidden session, because services can only read the home.

### With Fedora, or a screen that is built in on its side

- Our own page is only text there and takes no mouse.
- SELinux only watches for the last seconds of the power-off and the first ones of the second start. Then it guards the hidden session like the normal one.

### With Ubuntu

- Your desktop is GNOME when you chose no other, so read that group too.
- `snapd` looks for new versions of its programs in the hidden session too. So the company behind Ubuntu sees that this laptop is on, and what it loads, often some hundred MB, takes room in memory until the end.

### With other disks, memory cards or a network drive

- What your normal system mounts or unlocks by itself at the start (`/etc/fstab`, `/etc/crypttab`) is not there, also not a folder from the network.
- When you mount a network drive (NFS) into your hidden home yourself and it goes away, the session is not saved any more until the power-off, and nothing tells you. The power-off takes the drive away and then saves your files.
- In the built-in slot for memory cards the file manager shows only cards with a partition on them, as cameras make them.
- Programs that talk to a disk in its own language do not work in the hidden session. You can't burn a disc, ask a disk for its health (`smartctl`), trim it (`fstrim`) or change its firmware.

### With Bluetooth, a fingerprint reader or a Thunderbolt dock

- Some chips and devices have a memory of their own. A finger that you teach to the fingerprint reader, a Thunderbolt dock that you allow for the first time and a Bluetooth device that you pair in the hidden session can stay there. Do such things in your normal system.

### With a printer, or a login from a company or a university

- A printer can keep what you print for a while. An office printer often has a list with the name of the file, your login name and the time.
- When your login comes from the server of a company or a university, that server hears of a login in the hidden session too, as soon as it can be reached. It can write down when it was and from where.

### With sudo in the hidden session

- A file that you made with `sudo` is saved only at the end of the session. Until then the program tells you that you are not allowed to read it.
- Ordinary use writes nothing to the disks. Whoever has full rights in the hidden session and wants to write there still can, for example with a part of Linux made for it, or by calling a disk again and being faster than our lock.

### When a public line goes wrong

- If you mistype `export HISTFILE=` and never get to "Ready", the lines after it stay in the history of root. The same happens when your shell writes every line at once.
- A mistake can put the first file on your disk, for example one `&` instead of two. When it starts all the same, it tells you and deletes the file. Somebody who searches the whole disk can still find it.
- The last public line looks at the first file before it starts, so one wrong sign there counts. With an `n` in place of the big `L` it can start what came from the internet without looking. With a big `J` too much beside the `O` in the line before, a hacked website can choose the name of its file, and then it starts too. When a mistake keeps `cd /run` from working, it takes a file with that name out of the home of root. Only root can put one there.
- The download of the first file has no time limit. When it hangs you have to press Ctrl C yourself. Until then a hacked place can fill a part of the memory. What came stays there until the right file comes or the laptop is off.
- When a download still hangs in another terminal, whoever holds that place can swap the file between the look and the start. So never type the lines in two terminals at once.
- On a Linux that does not let `curl` write into `/run` the public lines never work. A rule of AppArmor for `curl` does that, and so does the `curl` of snap. The long name of the first file can get into the log on your disk then, also when AppArmor guards `b2sum`. NixOS does not do that by itself. The name also gets there when you type `su` in place of the last `sh`.
- When `curl` crashes, the whole line can stand in the log.

### When a save, the storage company or the clock goes wrong

- When the clock of the laptop was ahead in one session, all later sessions count as one day until that day has come. Until then only the last saves stay, and the older ones between go. The newest one is always right.
- A free account at BorgBase has room for 10 GB. When the storage place is full, all old saves but the last are deleted there.
- When the storage company has lost a piece of a file, all other files open, and the file `Lost files` in the hidden home names the missing ones. They stay gone when the company finds the piece again later. For some weeks the program then says every hour that it can not tidy up.
- When a piece is lost and the storage place is full in the same session, nothing can be saved until you get more room at the company.
- When a storage company takes nothing at all, it can be 5 minutes until the program says so.
- A save every five minutes can catch a program while it writes, for example a database. Its files can be torn in that save. At the end all programs have stopped before the last save, so this only counts when the last save does not come.
- Your words lead to the address that you typed in the setup, with the password in it. When the company changes one of them, your words still lead to the old one. If your other place still opens, type `sh /run/setup second` in that session and give it the new address. Else click "Type the storage place" on the page that comes, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md). After that your words are enough again.

### When our websites or the places of our program are away

- When all three places of the program are gone for good, the line that you type more is `export P=ADDRESS`. Your words stay the same. See "Another address" in [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md).
- The public line, one of the three places and one of the two websites that know the way to your files live behind the one name `nails.run`. It has to be paid for ever. When it is lost, only the long addresses at GitHub and GitLab or a new one are left. The project also has to keep both websites for ever.
- Each of these two websites takes about one new name a second, from all people together. So somebody can keep everybody from the setup and from new words for as long as they go on, and one request a second from one computer is enough for that. Words that are set up already still open their files. For that one website has to answer that knows their way. When not both know it, a message comes in the session and it tries again every hour.
- When one place is silent, every start takes up to a minute longer. When one of the two websites is silent, the look at your words takes 15 seconds more too. For each key that was ever replaced it can be 20 seconds more. When one place is gone for good, you read "Only 2 of 3 places" at every start. Then you see less well when somebody holds back a new version.
- GitLab answers one address on the internet only 60 times an hour, and we do not know if our files count for that. People behind one VPN, in one office or in one mobile network share such an address and can get nothing from GitLab. It also gives out a file only 300 times a minute to all people together, so somebody can use that up for everybody. People in some countries, like Iran, get nothing from it. Then you read "Only 2 of 3 places" too, and the two others are enough.

### When you want an older file back

No button of ours brings back a single file from an older save, but these lines do. Open a terminal in the hidden session, type `sh` and then:

```sh
. /run/second/my/key
export RESTIC_REPOSITORY="rest:${places%% *}" RESTIC_PASSWORD="$key"
/run/second/restic snapshots --compact
/run/second/restic restore NUMBER --target older --include "/Documents/plan"
```

The third line shows all saves. Each begins with a short name of eight letters and digits, and then comes its date. Type the name of the one you want in place of `NUMBER`, and the name of your file or folder in place of `Documents/plan`. It lies in the folder `older` of your home then. With `${places##* }` in the second line it comes from your second storage place.
