# Everything you lose

The guide names the big ones. This is the whole list, sorted by what you may ask. Read it once before you put real files in here, best together with somebody who knows Linux.

## Your words and your files

- If you lose the five words, the files are gone. Nobody can help you.
- Take one of the first five words that the setup draws. The nicest of a hundred are easier to guess.
- Nothing is saved until the setup says "Done". If you stop before that, the words on your paper are worth nothing.
- Whoever has your five words has your files.
- On a laptop with another login name the five words need the old login name too. Choose "Another login name" after the first try, every time. That laptop has to run a Linux that this program knows.
- Without internet there are no hidden files in that session.
- What you wrote after the last save is lost when the internet stays away at the end. The same happens when you hold the power button. After the click on "Power off" you can't choose another Wi-Fi any more, only plug in a network cable.
- An old save can only be recognized by its date. Look at it every time.
- A file that you delete stays in the older saves for several weeks, and longer when you use this rarely.
- When the clock of the laptop was ahead in one session, all later sessions count as one day until that day has come. Until then only the last saves stay, and the older ones between go. The newest one is always right.
- When the storage place is full, all old saves but the last are deleted there.
- When the storage company has lost a piece of a file, that file is gone for you, or a whole folder when the piece held its list. All the others open, and the file `Lost files` in the hidden home names the missing ones. They stay gone when the company finds the piece again later. For some weeks the program then says every hour that it can not tidy up.
- When a piece is lost and the storage place is full in the same session, nothing can be saved until you get more room at the company.
- When one of your two storage places spoils a small file, the other one brings it and the next save repairs the first. If that does not work, the last page says so. A spoilt big file gives an error when you open it, and no page says why. When your second place still has it, the typed lines below bring it from there.
- Only your home comes back. What you change outside of it is forgotten, for example settings in `/etc`, a VPN or a Wi-Fi that you add for the whole laptop, the machines of `virt-manager` in `/var/lib/libvirt` and the volumes of Docker.
- When your normal system keeps `/home` or folders in it at another place (impermanence), they are missing below "Normal files". You find them at their real place, for example `/persist/home`.
- The folder `.cache` in the hidden home is not saved, and neither are the caches of Flatpak and snap programs. Programs keep only copies there.
- A file that you made with `sudo` is saved only at the end of the session. Until then the program tells you that you are not allowed to read it.
- New big files take long to go. 1 GB needs about 14 minutes with 10 Mbit a second. No other save begins meanwhile, and the screen does not say so. The letter that you write in that time goes with the save after it.
- At every start and at the end all files in your home become your own. Containers that keep files of other users there, like a database in podman, can break by that.
- When a storage company takes nothing at all, it can be 5 minutes until the program says so. We let a made-up company fail in more than 30 ways, and the screen never said "Saved" when the files were not there.
- Every save reads all files in memory again, because a program can change an open file without changing its date. With 3 GB that takes 6 to 9 seconds every five minutes. What waits online is not read again.
- A save every five minutes can catch a program while it writes, for example a database. Its files can be torn in that save. At the end all programs have stopped before the last save, so this only counts when the last save does not come.
- When one of your two storage places was not reached at the end of a session, both have to be there once in the next one. Until then a big file lies at only one of them.
- When the place with your newest files does not answer and you go on all the same, your next save counts as the newest one. What lay only there stays in an old save, for about an hour when it is of the same day, else for some days or weeks. New words in a later session leave it behind, and `empty` deletes it. No button of ours brings it back, only the typed lines below.
- An ordinary cloud (WebDAV) as your second storage place is new. No company was tried yet, only servers of the same kind on our own computers. Your five words then also open everything else in that cloud account, so take a new one that has nothing else in it, and never sync it on this laptop, else its app writes our folder to your disk. Many clouds keep deleted files in a bin for some weeks. Until you empty it, your old saves can need room there and your old words can still open them. When the line breaks, halves of files can need room there for an hour or two. After about ten wrong passwords a Nextcloud says no to the right one too for a while. Read, not tried: Koofr does so for an hour, and the free accounts of pCloud and Infomaniak have no WebDAV.
- A slow second place can miss your newest files for some sessions. It gets a quarter of an hour in each save, and at the end you can switch off as soon as one place has everything. Until it has caught up the program says "Only in one of your two places".
- When you put another company in the place of your second one, the files at the old one stay there until you delete them. Your words still open them.
- Two laptops with the same words at the same time can harm each other's saves.
- The way to your files stands at two link services, and the project has to keep both for ever. When both have lost it, you have to type the address of your storage place yourself, with the name and the password there. So you still need a way to log in at that company, and the mailbox that you made for it.
- Your words lead to the address that you typed in the setup, with the password in it. When the company changes one of them, your words still lead to the old one. If your other place still opens, type `sh /run/setup second` in that session and give it the new address. Else click "Type the storage place" on the page that comes, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md). After that your words are enough again.

No button of ours brings back a single file from an older save, but these lines do. Open a terminal in the hidden session, type `sh` and then:

```sh
. /run/second/my/key
export RESTIC_REPOSITORY="rest:${places%% *}" RESTIC_PASSWORD="$key"
/run/second/restic snapshots --compact
/run/second/restic restore NUMBER --target older --include "/Documents/plan"
```

The third line shows all saves with their numbers and dates. Type the one you want in place of `NUMBER`, and the name of your file or folder in place of `Documents/plan`. It lies in the folder `older` of your home then. With `${places##* }` in the second line it comes from your second storage place.

## What stays on this laptop

- Secret files that lie on this laptop already stay on its disk. Copying them into the hidden session does not take them away there. When you delete them in your normal system, somebody who searches the whole disk can perhaps still find them.
- Your browser writes the names of our pages into its history on the disk when you read them on this laptop. Deleting the history helps a little, but a search of the whole disk can perhaps still find them.
- Your normal system keeps some marks. Its log says that you became administrator shortly before you switched off, also when you only look around, and that a terminal used some more memory and processor time. No address and no hidden file stands there, and no program of ours. But it can show that about 120 kB came from the internet at that moment, and somebody who reads the log can count such days. So type `sudo -i` and `sh` on other days too.
- The paper with the three lines shows that you use this. The lines themselves are no secret.
- The history of your own terminal keeps `sudo -i`, like every other line that you type there. The history of root and the log of your normal system can keep the word `sh`.
- A keyboard helper that learns your words, like ibus-typing-booster, keeps every word of the lines with its time, and `export HISTFILE=` does not help against that. Switch to a plain keyboard before you type them.
- On Arch Linux, Fedora, Debian and Ubuntu the disk keeps for each program when it was last read, at most once a day. Our lines read some that hardly anybody uses, like `b2sum` and `unshare`. So somebody who can open your disk sees the day and time when you last began a session. The word `noatime` in the line of `/` in `/etc/fstab` switches that off for every program. NixOS keeps no such times for its programs.
- When a program on your laptop keeps a list of all that runs (`atop`, process accounting, a rule of `auditd` for `execve`), of the names that it looks up (AdGuard Home, Pi-hole) or of what you allowed (OpenSnitch), our start stands in it. When `sudo` is set to record terminals (`log_output`), the whole lines do. Switch such records off some days before you begin.
- Many VPN and proxy programs write every address into the log too, for example sing-box, v2ray and mihomo with their usual settings. Then `nails.run` stands there. Switch their log off before you begin (`"log": {"disabled": true}` for sing-box, `log-level: silent` for mihomo, `"access": "none"` for v2ray and Xray).
- When your Linux checks names itself (`DNSSEC=yes`), a Wi-Fi that gives false answers can bring the name `nails.run` into your log. When `curl` crashes, the whole line can stand there.
- The normal system notes the charge of the battery every few minutes and keeps that for a week. After a session on the battery there is less in it than before the power-off. Keep the laptop on the cable.
- The drive counts the hours that it runs and how often it starts, also in the hidden session (`smartctl` shows it). Somebody who compares that with the log of your normal system sees that hours are missing. No program can stop that.
- A short press on the power button does not switch off at once. The desktop asks first and shows your files behind the question. GNOME goes on by itself after a minute and saves, KDE waits for your click. On the locked screen of GNOME a short press does nothing.
- If you hold the power button in the hidden session or the battery runs empty, the drive counts a hard power-off, but the log of your normal system says that all went well. So always end with "Power off".
- Some laptops write the date and time of every start and power-off into a list of their own, outside of the disk. ThinkPads do (F1 at the start, Main, BIOS Event log), and many from Dell probably too. On a ThinkPad the emptying is written down as well. Look before you begin, and take another laptop when this can harm you. We read this in the pages of the makers and have not seen it ourselves.
- The security chip (TPM) counts how long the laptop was on in all, and everybody who starts a Linux from a stick can read that number. A disk with a SATA plug keeps a list of its temperature for the last hours. Both can show that the laptop was on when its log says it was off.
- Programs that write down the numbers of the drive or the network (smartd, sysstat, vnstat) keep them with their times. Take them out of your normal system when you don't need them.
- If the laptop sleeps to disk after you typed the lines and before "Power off", the lines and our program go to the disk with everything else. The same can happen when memory is short and your normal system has swap on a disk. So close big programs before you begin.
- Memory keeps what was in it for some seconds after the laptop is off, and longer when it is very cold. So after "Saved" the laptop writes zeros over it before it goes off or restarts. That takes a few seconds. Some names can stay, like that of your storage place, and so do the memory of a graphics card and what a program holds that does not end. Very rarely another small piece stays, and your five words can be in it. When you hold the power button or pull the plug, nothing is emptied. Then stay with the laptop for a minute.

## What others see

- Somebody who watches sees the laptop come back after "Power off", with a page that asks for five words.
- Your router, the Wi-Fi and your internet provider see the names `nails.run`, `start.nails.run` and GitHub at every session. Without Tor they also see the second link service, your storage company and which websites you open. They do not see your words or your files. All of them, and GitHub too, see when you use it.
- What you do in the hidden session goes out under your own internet address, like in your normal system, unless you choose Tor on our page. Tails always sends it through Tor.
- Whoever holds one of the places sees the internet address of everybody who starts this. That is also true for a stranger who buys the name of a place after it ran out.
- Both link services belong to the project. Whoever runs one of them or breaks into it can see which internet address asks for which name and when. So they know which sessions had the same words. They do not see the words, the files or your storage place. Our service writes none of it down, but you can't check that.
- Whoever gets the list of a link service or a copy of it can try out words at home, against everybody with the same login name at once. Five drawn words are made to hold against that. The list has no dates, but the daily copies that a web host makes can show on which day a name came.
- When your addresses are long or when you took another second place, your link lies at each service in several pieces. The service sees that the same computer asks for all of them.
- Whoever runs both link services can hold back your newest change of a place. Then your saves go to the place that you replaced, and no page tells you.
- The storage company sees during the session when you open a big file and how much of it you read.
- Your storage company can write down when you were there. BorgBase keeps a list with the time and most of the internet address, and gives out what it has when a court orders it. So it has a calendar of your sessions. With Tor the address in it is not yours, but the times are the same.
- At BorgBase each storage place has a name of its own in its address. Without Tor your router and your provider see that name at every session, at home and on the road, and can tie it to you.
- A storage company writes to your mailbox, for example when nothing was saved for a long time. Don't have such a mailbox on your phone or in your normal system.
- With a VPN your router and your provider only see the VPN. The VPN company then sees all those names and when you use them. It can promise to keep no list, but you can't check that.
- A VPN has to be on every day, also when you don't use this. Otherwise it shows the days of your sessions by itself.
- In some countries a VPN is blocked or forbidden, for example in China, Russia and Myanmar. There it can bring you into danger. Tor stands out there too.
- A VPN does not make you nameless. Your storage account and every login in the browser still say who you are.
- Our program waits for the VPN only when it was on while you typed the lines. It finds one that takes all your traffic through a network device of its own, like WireGuard and OpenVPN do. It does not find a proxy or an IPsec VPN without such a device, and it only looks at the older kind of internet address (IPv4).
- When the VPN ends in the middle of a session, only our saves stop. Your browser and all other programs go on without it, and so does a big file that you open. A save that runs in that moment can go on for up to three seconds. The kill switch that many VPN programs have can close these gaps.
- When the name server of the VPN gives no good answer, our program that saves asks the one of your router. Then your router and your provider see the name of your storage company all the same. For a VPN of NetworkManager type this once in your normal system, with the name that `nmcli con` shows: `nmcli con modify NAME ipv4.dns-priority -50`
- A VPN whose password only your desktop knows can't come before you log in. Then you read "Your VPN is not there" at every session. You can choose "Go on without it", but then your files come without the VPN.
- When you sign in to the sync of your browser, the pages of the session go to your normal browser too. The same is true for every other account that you use on both sides.

## With Tor

It is off until you choose it on the page with the words. Then this is lost or not solved:

- The public lines ask in the open. So your router and your provider see `nails.run`, `start.nails.run` and GitHub at every session all the same. The file with Tor comes from there too, and right after it they see that this laptop uses Tor, how long and how much. So they know the days of your sessions.
- In a country that watches or forbids Tor the try alone can harm you.
- Somebody who sees your line and also your storage company or a website can compare the times. When few people use this, one to three sessions are enough to know that it is you. Tor hides who you are from each of them alone, not from both together.
- One session without Tor shows your storage company where you are, for all the others too. Our page asks you when you forget it, but only when you made the setup or the new words in a session with Tor. When no link knows the way and you type the address of your storage place yourself, it asks everybody. Whoever runs a Wi-Fi can block Tor so that you give up.
- When you forget Tor, both link services are asked in the open before our page can ask you. They see your internet address and the name that your words make, not your words, your files or your storage company. Also when you remember it, one of them lies on the same computer as the program, which was fetched in the open some minutes before.
- Each session takes other computers of Tor, because nothing is kept. When one in a hundred of them belongs to somebody bad, you have had such a one at the entry in 63 of 100 cases after a hundred sessions. It sees your internet address then, but not where you go.
- The services of your normal system speak in the open like on every day, for example the time, a sync or a VPN. Only the names that they look up go through Tor, and all names of the laptop take the same way. So the last computer of Tor sees them side by side, for example the name of your own server at home and the one of your storage company. Switch off such a sync before you begin.
- A proxy that runs as a service of your normal system (sing-box, v2ray, privoxy) goes around Tor. When your Linux or your browser is set to use it (`http_proxy`), your pages and the setup go through it and not through Tor. Take that setting away first.
- With full rights a program can go around Tor. `sudo` alone does not do that. A service that you start yourself (`systemd-run`), an emptied firewall (`nft flush ruleset`) and programs that build their own network packets do.
- A program that brings a Tor of its own, like OnionShare, does not work in a session with Tor, because the Tor network does not let one Tor go through another one. Only Tor Browser takes ours, and addresses that end in `.onion` open only there. On some desktops it does not know that and wants to connect by itself. Then start it in a terminal with `TOR_PROVIDER=none` before its name.
- A website can know your ordinary browser again by its looks, also through Tor. Tor Browser hides that better. And whoever you log in to knows who you are.
- Everything that you start goes through Tor or nowhere. So most video calls, online games and `ping` do not work, nor does a Wi-Fi that has only the new kind of internet addresses (IPv6), nor other devices of your own network, like the page of the router.
- Tor is slow. 20 small files are there about 15 seconds after the words in place of 4, and with 60 MB it is about 50 in place of 9. The last save of 1 GB took 6 to 10 minutes in place of 3 and a half, and a photo of 10 MB opened after 6 seconds in place of 1. With two storage places the second one misses your newest files more often, because it only gets a quarter of an hour in each save.
- On a weak Wi-Fi Tor can need some minutes to begin. Then the page says that it does not answer. Press Enter there to try again.
- Some websites refuse Tor or ask for a puzzle each time. In one count it was every fourth of the big ones. Banks and shops can lock an account when you come from another country every day.
- What you print goes to a printer of your network in the open, and so does the question for a name that ends in `.local`. Services of the normal system do both.
- Containers and virtual machines that a service of the system runs have no internet. But a virtual machine with a bridge to your cable speaks in the open.
- When your Linux checks the signatures of names (`DNSSEC=yes`), it does not do that in this session, because Tor does not bring them.
- When your Linux got a new kernel and did not restart since then, the part that sends everything through Tor can be missing. Then the page says that Tor does not answer. Restart once before you begin.
- Tor comes only from the two places of the program. When both are gone and you start from another address or from a stick, there is no Tor.
- With a VPN of your normal system Tor goes through the VPN. When the VPN ends in the middle, Tor goes on without it and your provider sees that you use it. When you start or restart a VPN of `wg-quick` in the middle, nothing opens any more until the next session.

## While you type the lines

- If you mistype `export HISTFILE=` and never get to "Ready", the lines after it stay in the history of root. The same happens when your shell writes every line at once. A mistake can put the first file on your disk, for example one `&` instead of two. When it starts all the same, it tells you and deletes the file. Somebody who searches the whole disk can still find it.
- The last public line looks at the first file before it starts, so one wrong sign there counts. With an `n` in place of the big `L` it can start what came from the internet without looking. With a big `J` too much beside the `O` in the line before, a hacked website can choose the name of its file, and then it starts too. When a mistake keeps `cd /run` from working, it takes a file with that name out of the home of root. Only root can put one there.
- The download of the first file has no time limit. When it hangs you have to press Ctrl C yourself. Until then a hacked place can fill a part of the memory. What came stays there until the right file comes or the laptop is off.
- When a download still hangs in another terminal, whoever holds that place can swap the file between the look and the start. So never type the lines in two terminals at once.
- On a Linux that does not let `curl` write into `/run` the public lines never work. A rule of AppArmor for `curl` does that, and so does the `curl` of snap. The long name of the first file can get into the log on your disk then, also when AppArmor guards `b2sum`. NixOS does not do that by itself. The name also gets there when you type `su` in place of the last `sh`.
- A proxy only counts when your Linux sets it for everybody (`networking.proxy`) or when you type `export https_proxy=ADDRESS` after `sh`. The settings of root for `curl` (`.curlrc`) never count.

## In the hidden session

- What your normal system mounts or unlocks by itself at the start (`/etc/fstab`, `/etc/crypttab`) is not there, also not a folder from the network.
- On Fedora our own page is only text and takes no mouse, because Fedora leaves out the part of Linux that the picture is drawn into (`/dev/fb0`). A small laptop with a screen that is built in on its side gets only text too.
- On Ubuntu `snapd` looks for new versions of its programs in the hidden session too. So the company behind Ubuntu sees that this laptop is on, and what it loads, often some hundred MB, takes room in memory until the end.
- SELinux (Fedora) only watches for the last seconds of the power-off and the first ones of the second start. Then it guards the hidden session like the normal one.
- Everything you do has to fit into memory. The hidden home gets up to 45 % of it, and what you change outside of the home up to 35 %. At least 1.5 GB stay for the programs that run, so on a laptop with less than 8 GB both get less. When your normal system keeps `/tmp` in memory (`boot.tmp.useTmpfs`), that comes on top.
- The hidden session has no swap on a disk and no sleep. It can not open a locked USB stick, and it can only read an ordinary one.
- Ordinary use writes nothing to the disks. Someone who has full rights in the hidden session and wants to write there still can, for example with a part of Linux made for it, or by calling a disk again and being faster than our lock.
- Programs that talk to a disk in its own language do not work in the hidden session. You can't burn a disc, ask a disk for its health (`smartctl`), trim it (`fstrim`) or change its firmware.
- After "Power off" every program gets half a minute to end. One that needs longer is stopped, and what it had not written down yet is lost. While "Closing your programs" stands there, don't hold the power button. What you did since the last save is only saved after that.
- When you mount a network drive (NFS) into your hidden home yourself and it goes away, the session is not saved any more until the power-off, and nothing tells you. The power-off takes the drive away and then saves your files.
- A program that you install in the hidden session is gone when you switch off. Install it in your normal system before, for all users, because `flatpak --user` and `nix profile` put it into the normal home. For a program that the normal system must not know, write the usual command into a file `programs` in the hidden home and type `sh programs` every session.
- Every service of your normal system runs in the hidden session too, like a VPN or a file sync, and most stay until the last save is done. So others can see that the laptop is on, for example the other devices of a sync, a monitoring program or somebody who logs in over ssh. A program that shows the services of the laptop to others (node exporter, netdata) shows the names of ours too. Timers rest, also your own ones, and so does `cron`.
- These services see your normal home and not the hidden one, and they can only read it. A sync that keeps its notes in the home or home-manager as a part of NixOS stops with an error, and no container of Docker starts. A machine of `virt-manager` that starts by itself brings its whole disk into memory and can fill it, so switch that off first. No service can read the log of the session, so `fail2ban` for example stops nobody. A service that mounts a folder for the others or makes a network for them (`ip netns`) does not work either. Two things are not closed. A service whose settings bind a folder of the home to another place (`BindPaths`) sees that folder of the hidden home. A program that your normal system starts as a part of your own login (`systemd.user.services`, or by itself like KDE Connect) sees everything and has the internet, so switch such a sync off first.
- A big file (over 1 MB, in hidden folders over 50 MB) comes only when you open it. Without internet it gives an error after 20 to 40 seconds. If you want it offline, copy it first.
- A program that opens a big file to change it brings all of it into memory. So does a copy. A new name doesn't. The disk of a virtual machine takes its full size in memory then, with all the empty room in it.
- If you have more big files than memory, you need Linux 6.5 or newer on each laptop. When they can't stay online one time, our screen says so and you can try again.
- With podman, distrobox or Docker without root in the hidden home all files come before the login, also the big ones. In a session where big files are online such programs can't make containers in the home.
- When the program that shows the big files ends by a fault, they don't open until the next session. They are saved all the same.

## Whom you trust

- If somebody has already changed your normal system, for example with a program that reads along, the hidden session is not safe either. It runs on the same Linux. Tails starts a Linux of its own from a stick and is better there.
- A bad program that you run in the hidden session gets the key of your files and the login of the storage place. It can read and delete them later too, from anywhere. New words and a new place end that, see [NEW-WORDS.md](NEW-WORDS.md).
- Three people of the project hold a key each, and two keys have to sign a new version. Two of these people together, or somebody who steals two keys, can send a bad program to everybody, and nobody sees it. That is true for the first three keys for ever, also when others have taken their place.
- The new kind of signature is young. If somebody finds a way to forge it, or if a Linux takes it out one day, everybody needs new words. No later program can repair that, because the first file never changes.
- An old version of the program stays genuine. You get the newer one of two places, so somebody who wants to send you an old one has to hold one place and block the other. Then you read "Only 1 of 2 places had this program". Our screen shows the date of the program before you type the words and warns you when it is 90 days old. That you had a newer one before it can only tell when your files are there. By then the old one has had your words.
- The signature of the program and the locks of your files are made to hold against quantum computers. The connections and your own Linux are not everywhere. Such a computer does not exist yet, but somebody can record your connections now and open them later. Your files stay locked even then. But they show which public links you fetched. When your storage company only takes connections of the old kind, your login there stands in the recording too, and with it somebody can delete your files. The last page of the setup tells you when that is so. Some companies offer a login that can add files and not delete them. With that nobody can delete them. Our program works with it, but the old saves stay there, it tells you so again and again, and `empty` can't delete the old files.
- Once such computers exist, somebody in your internet can pretend to be your storage company and get your login, until all websites have certificates of a new kind. Nobody can start a false program that way or read your files.
- When both places of the program are gone for good, you have to find the new address yourself and type one more line every session, `export P=ADDRESS`. The words stay the same. The program can't tell you that, so read now where help stands, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md).
- The public line, one of the two places and one of the two link services live behind the one name `nails.run`. It has to be paid for ever. When it is lost, only the long address at GitHub or a new one is left, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md).
- Each link service takes about one new name a second, from all people together. So somebody can keep everybody from the setup and from new words for as long as they go on, and one request a second from one computer is enough for that. Words that are set up already still open their files. For that one service has to answer that has their link. When not both have it, a message comes in the session and it tries again every hour.
- When one place is silent, every start takes up to a minute longer. When one of the two link services is silent, the look at your words takes 15 seconds more too. For each key that was ever replaced it can be 20 seconds more. When one place is gone for good, you read "Only 1 of 2 places" at every start. Then you can't see any more when somebody holds back a new version.
