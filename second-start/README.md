# Second start

Your own Linux, a second time, for one session. You type six short lines, click "Power off" and the laptop starts the same system again on top of memory. Your disks are closed by then. Five words bring your hidden files from the internet, and at the end they go back there. No hidden file and no program of ours is written to the disks of the laptop.

This is a test version for NixOS. Nothing lies at the addresses yet, and some of them are pretended, so it works in the tests and nowhere else.

## What you lose

- If you lose the five words, the files are gone. Nobody can help you.
- Whoever has your five words has your files.
- Three keys can sign a new version, and two of them have to. Whoever steals two of them can send a bad program to everybody, and nobody sees it. That is true for the first three keys for ever, also when others have taken their place.
- This version runs only on NixOS, and most other Linuxes of today are too old for it. The signature is of a new kind that is made to hold against quantum computers, and only OpenSSH 10.6 of October 2026 and newer ones can check it. No old kind counts in its place. NixOS 26.05 has it with its updates, and NixOS 26.11 from the start.
- The new kind of signature is young. If somebody finds a way to forge it, or if a Linux takes it out one day, everybody needs new words. No later program can repair that, because the first file never changes.
- An old version of the program stays genuine. You get the newer one of two places, so somebody who wants to send you an old one has to hold one place and block the other. Then you read "Only 1 of 2 places had this program". Our screen shows the date of the program before you type the words and warns you when it is 90 days old. That you had a newer one before it can only tell when your files are there. By then the old one has had your words.
- The signature of the program and the locks of your files are made to hold against quantum computers. The connections and your own Linux are not everywhere. Such a computer does not exist yet, but somebody can record your connections now and open them later. Your files stay locked even then. He sees which public links you fetched. When your storage company only takes connections of the old kind he gets your login there and can delete your files. The setup tells you when that is so. Some companies offer a login that can add files and not delete them. With that he can't delete them either. Our program works with it, but the old saves stay there, it tells you so again and again, and `empty` can't delete the old files.
- Once such computers exist, somebody in your internet can pretend to be your storage company and get your login, until all websites have certificates of a new kind. He can't start a false program that way and he can't read your files.
- If somebody has already changed your normal system, for example with a program that reads along, the hidden session is not safe either. It runs on the same Linux. Tails starts a Linux of its own from a stick and is better there.
- The drive counts the hours that it runs and how often it starts, also in the hidden session (`smartctl` shows it). Somebody who compares that with the log of your normal system sees that hours are missing. No program can stop that.
- The normal system notes the charge of the battery every few minutes and keeps that for a week. After a session on the battery there is less in it than before the power-off. Keep the laptop on the cable.
- When a program on your laptop keeps a list of all that runs (`atop`, process accounting) or of the names that it looks up (AdGuard Home, Pi-hole), our start stands in it. Many VPN and proxy programs write every address into the log too, for example sing-box, v2ray and mihomo with their usual settings. Then `nails.run` stands there. Switch their log off before you begin (`"log": {"disabled": true}` for sing-box, `log-level: silent` for mihomo, `"access": "none"` for v2ray and Xray).
- On a laptop with another login name the five words need the old login name too. Choose "Another login name" after the first try, every time.
- Without internet there are no hidden files in that session.
- When both places of the program are gone for good, you have to find the new address yourself and type one more line every session, `export P=ADDRESS`. The words stay the same. The program can't tell you that, so read now where help stands, see "When nothing comes".
- Your router, the Wi-Fi and your internet provider see the names `nails.run`, `start.nails.run`, GitHub, the two link services and your storage company at every session. They do not see your words or your files.
- The public line and one of the two places live behind the one name `nails.run`. It has to be paid for ever. When it is lost, only the long address at GitHub or a new one is left, see "When nothing comes".
- When one place is silent, every start takes up to a minute longer. For each key that was ever replaced it can be 20 seconds more. When one place is gone for good, you read "Only 1 of 2 places" at every start. Then you can't see any more when somebody holds back a new version.
- Whoever holds one of the places sees the internet address of everybody who starts this. That is also true for a stranger who buys the name of a place after it ran out.
- What you wrote after the last save is lost when the internet stays away at the end. The same happens when you hold the power button.
- Your normal system keeps some marks. Its log says that you became administrator shortly before you switched off and that a terminal used some more memory. No address and no hidden file stands there, and no program of ours. But it can show that about 120 kB came from the internet at that moment, and somebody who reads the log can count such days. So type `sudo -i` and `sh` on other days too.
- If you mistype `export HISTFILE=` and never get to "Ready", the lines after it stay in the history of root. The same happens when your shell writes every line at once. A slip can put the first file on your disk, for example one `&` instead of two or `>/$a` instead of `>$a`. When it starts all the same, it tells you and deletes the file. Somebody who searches the whole disk can still find it.
- A proxy only counts when your Linux sets it for everybody (`networking.proxy`) or when you type `export https_proxy=ADDRESS` after `sh`. The settings of root for `curl` (`.curlrc`) never count.
- When your Linux checks names itself (`DNSSEC=yes`), a Wi-Fi that gives false answers can bring the name `nails.run` into your log. When `curl` crashes, the whole line can stand there.
- The history of your own terminal keeps `sudo -i`, like every other line that you type there. The history of root can keep the word `sh`.
- Somebody who watches sees the laptop come back after "Power off", with a page that asks for five words.
- GitHub, the storage company, the link services and your internet provider see when you use it.
- Every service of your normal system runs in the hidden session too, like a VPN or a file sync. So others can see that the laptop is on, for example the other devices of a sync, a monitoring program or somebody who logs in over ssh. Timers rest, also your own ones.
- These services see your normal home and not the hidden one, and they can only read it. A sync that keeps its notes in the home, Docker with a folder of the home or home-manager as a part of NixOS stops with an error. A service that mounts a folder for the others or makes a network for them (`ip netns`) does not work either. Two things are not closed. A service whose settings bind a folder of the home to another place (`BindPaths`) sees that folder of the hidden home. A program that your normal system starts as a part of your own login (`systemd.user.services`, or by itself like KDE Connect) sees everything and has the internet, so switch such a sync off first.
- When you sign in to the sync of your browser, the pages of the session go to your normal browser too. The same is true for every other account that you use on both sides.
- If the laptop sleeps to disk after you typed the lines and before "Power off", the lines and our program go to the disk with everything else. The same can happen when memory is short and your normal system has swap on a disk. So close big programs before you begin.
- The memory keeps what was in it for some seconds after the laptop is off, and longer when it is very cold. Tails empties it before that and this program does not. So stay with the laptop for a minute.
- The hidden session has no swap on a disk and no sleep. It can not open a locked USB stick, and it can only read an ordinary one.
- Ordinary use writes nothing to the disks. Someone who has full rights in the hidden session and wants to write there still can, for example with a part of Linux made for it, or by calling a disk again and being faster than our lock.
- Programs that talk to a disk in its own language do not work in the hidden session. You can't burn a disc, ask a disk for its health (`smartctl`), trim it (`fstrim`) or change its firmware.
- Everything you do has to fit into memory. The hidden home gets up to 45 % of it, and what you change outside of the home up to 35 %. At least 1.5 GB stay for the programs that run, so on a laptop with less than 8 GB both get less. When your normal system keeps `/tmp` in memory (`boot.tmp.useTmpfs`), that comes on top.
- A program that you install in the hidden session is gone when you switch off. Install it in your normal system before, for all users, because `flatpak --user` and `nix profile` put it into the normal home. For a program that the normal system must not know, write the usual command into a file `programs` in the hidden home and type `sh programs` every session.
- A big file (over 1 MB, in hidden folders over 50 MB) comes only when you open it. Without internet it gives an error after 20 to 40 seconds. If you want it offline, copy it first.
- When the program that shows the big files ends by a fault, they don't open until the next session. They are saved all the same.
- If you have more big files than memory, you need Linux 6.5 or newer on each laptop. When they can't stay online one time, our screen says so and you can try again.
- A program that opens a big file to change it brings all of it into memory. So does a copy. A new name doesn't. The disk of a virtual machine takes its full size in memory then, with all the empty room in it.
- With podman, distrobox or Docker without root in the hidden home all files come before the login, also the big ones. In a session where big files are online such programs can't make containers in the home.
- When one of your two storage places was not reached at the end of a session, both have to be there once in the next one. Until then a big file lies at only one of them.
- When the place with your newest files does not answer and you go on all the same, your next save counts as the newest one. What lay only there stays in an old save for some weeks, and no button of ours brings it back.
- New big files take long to go. 1 GB needs several minutes.
- Every save reads all files in memory again, because a program can change an open file without changing its date. With 3 GB that takes 6 to 9 seconds every five minutes. What waits online is not read again.
- The storage company sees during the session when you open a big file and how much of it you read.
- A file that you delete stays in the older saves for several weeks, and longer when you use this rarely.
- When the storage place is full, all old saves but the last are deleted there.
- The folder `.cache` in the hidden home is not saved. Programs keep only copies there.
- A file that you made with `sudo` is saved only at the end of the session. Until then the program tells you that you are not allowed to read it.
- Two laptops with the same words at the same time can harm each other's saves.
- An old save can only be recognized by its date. Look at it every time.

It needs NixOS 26.05 or newer with ext4 disks, NetworkManager, `curl`, OpenSSH 10.6 or newer (`ssh -V` shows it), 2.6 GB of memory and a PC with a 64 bit processor. Big files wait online from Linux 6.5 on, with an older one all files come before the login. The disks may be locked with LUKS. RAID, ZFS and thin volumes do not work. Your home has to lie below `/home`, and `boot.crashDump` has to be off, because it writes the memory to a disk when Linux crashes.

## The first session

Read all ten steps first, best on another device in a private window, because a browser keeps the name of every page. This page is gone when the laptop starts again.

Before you begin, save your open work, close big programs and plug in the cable. Switch off the log of your VPN or proxy program, see "What you lose". Take the ordinary terminal of your desktop. Konsole and QTerminal are fine as long as their scrolling is not unlimited. Never take the one of VS Code, Warp or a tmux that saves its windows, because they write what you type to the disk. Type every line and never copy one, because the desktop can write that to the disk too.

1. Open a terminal and type `sudo -i`. Press Enter after each line. When it asks for your password, type it. Nothing or only stars show. When it does not ask, never type it, or it can stay on the disk.

   Then type `sh`. Now `sh-`, a number and `#` stand in front of what you type, on some Linuxes only `#`. When a name or a folder stands there, type `sh` again. When it ends with `$`, close the window and begin again. Never leave out the `sh`, because the shell of root can keep every line on the disk.
2. Type the four public lines:

   ```sh
   export HISTFILE=
   cd /run&&a=calmpoemfundbceaucepaato
   rm -f $a;curl -qsm25 https://nails.run/$a>$a
   b2sum -l96<$a|tr 0-9 l-u|xargs sh
   ```

   The long name in the second line is always the same. This version is for tests, so only its beginning is: calm, poem, fund, and then twelve odd letters.

   The first time compare all four with a second place, a friend or a paper, and not only the words. One more sign in the last line could start a false file. Then keep them on paper. They are the same for everybody and no secret, but the paper shows that you use this.

   `|` is the upright bar and no letter: Shift and \ on a US keyboard, AltGr and < on a German one, AltGr and 6 on a French one, AltGr and 1 on a Spanish one. `l` is always the small letter L and `0` is always the number.

   The line with `curl` says nothing. Wait until `#` comes back, about 25 seconds at most. Then type the last line. Now you read "Looking for the program", mostly twice, then "Version" with a date, "Fetching the tools" and "Ready". That takes some seconds, and about a minute when one place is silent. Then it also says that only 1 of 2 places answered. The tools are 20 MB, so on a slow Wi-Fi nothing moves for some minutes.

   **When "Looking for the program" does not come, nothing has run.** There is one rule for it: press Ctrl C, look that `#` stands in front, compare your paper sign by sign and type **all four public lines** again. That also repairs a slip in `export HISTFILE=`, which the computer does not tell you. When Ctrl C does not help or `$` stands in front, close the window and begin again with `sudo -i`. Never press Ctrl \, because then Linux can write the line into the log on your disk. After "Looking for the program" do what the screen says.

   When it says "No such file" (in the language of your system), look at the long name before it. Never type that name. It can be the name of a false file and would start it.

   - **It begins with `btemdd`:** nothing came from the internet. Open a web page in the browser, because some Wi-Fis want a login there first. Look at the clock of the laptop. Take another Wi-Fi. Then take the other place, see "When nothing comes".
   - **Any other name:** a wrong file came, or a line has a slip. Compare once more. When it comes again, take the other place.

   When you give up before "Ready", press Ctrl C, type `export HISTFILE=` once more, look at every letter and then close the window. When it was looking for the program, wait half a minute before you switch off, or the log can name `curl`. Never type the lines in a second terminal while the first one still works.
3. Wait for "Ready". GNOME and KDE ask by themselves now if the laptop should switch off. Say yes. GNOME does it without an answer after 60 seconds and KDE after 30. On any other desktop click "Power off". You have ten minutes, and a second try needs a new terminal. "Restart" is an ordinary restart.
4. A page asks for five words. You have none yet, so click "First time here?". Mouse and keyboard both work. When this laptop can't draw the page you get the same as text on dark green. Then type the short word that stands before each answer, here `new`.
5. Log in as always. In the first session the desktop is plain dark green with GNOME, KDE Plasma, Xfce, MATE and LXQt, so that you know where you are. What you change there later stays. Others look as always. Nobody has seen this on a real desktop yet, only in tests. The setup opens by itself. When it does not, open a terminal and type `sh /run/setup`.
6. It shows five words like `tulip-agency-gullible-unusual-ajar`. Press Enter to take them, or type `new` for five others. Do not look for the nicest of a hundred, that makes them easier to guess. Write them and your login name on paper until you know them. Then type the words once from memory.
7. Make a mailbox and an account at a storage company that offers a restic repository over https. The screen shows a password for the account. Paste the address of the repository.
8. Paste a second address from another company, or press Enter.
9. Wait for "Done". Work. `stop` ends the setup before that, then the words on the paper are worth nothing.
10. Click "Power off" and wait for "Saved".

It saves by itself every five minutes. If a save fails, a message comes on the desktop and in every text terminal, and another one when all is saved again. Your normal files are in the folder "Normal files". You can read them there and you can't change them.

The hidden home begins empty, so your programs start like new. These lines bring the settings of your normal desktop and shell along, once. What you change later in the normal system does not follow. Everything in these settings comes along, also a password that you wrote there.

```sh
XDG_CONFIG_HOME="$HOME/Normal files/.config" dconf dump / | dconf load -f /   # GNOME
cp -rL ~/"Normal files"/.config/fish ~/.config/                               # fish
```

The first one also brings your normal background. Choose another one, so that you always know where you are.

## Every other session

1. Do steps 1 to 3 again. The lines are the same for everybody and never change. New versions come by themselves.
2. Look at the date of the program, then type your five words. The first letters of each are enough on the page, on the text screen type them whole.
3. Look at the date of the last save, press Enter and log in. When one of your two places does not answer, Enter alone is not enough. Then you say yourself if the date is right.
4. Click "Power off" when you are done and wait for "Saved".

If only your desktop knows the password of the Wi-Fi, our screen asks for it first. All other ways stand on each page, like another Wi-Fi, another keyboard or "Switch off". If the newest save does not come, "Open an older save" brings the one before it. If it says "Not saved yet" it tries again until it works. Only giving up twice ends that. If one file can't be read, "Save everything else" does so.

## New words, or another storage place

Do this when somebody saw your words or when you want another company. It takes two sessions. New words always need a new storage place and a new place always gets new words.

1. In the first session type `sh /run/setup change`. Type the words of now, take a new slip and make a new repository when it asks for one. When it says "Done" write "old" on the old slip and keep both.
2. Open the next session with the new words. When your files are there type `sh /run/setup empty` and then the old words. The program deletes everything that they open. If it stops in the middle type it again. When somebody saved with the old words after the change, it says that files did not come along and leaves that place alone. Open it with the old slip, take what you need and delete the repository at the company yourself.
3. Do the three things on the last screen. Change your password at the company, because it came from the old words too. Then delete the empty repository there. Then tear up the old slip.

Until the first session says "Done" the old words are good. After it both are, and the old ones open the old files. What you lose with it:

- Only the newest save comes along, not the older ones.
- Until the second step whoever has the old words still opens the old files. Until you changed the password they can perhaps log in at the company and delete the new ones.
- Whoever copied the old place before can still open that copy with the old words.
- For some days your files lie at the company twice, so they need twice the room.
- When both link services lose the new link after the second step, your words lead nowhere.

## When nothing comes

Write this part on the paper too. When you need it, the page with this text may be gone as well.

Before all of it: is every letter of the long name right, is the Wi-Fi logged in, is the clock right, does another Wi-Fi help?

1. **`nails.run` does not answer, or the file from there never starts.** Type all four public lines, with `start.nails.run` in place of `nails.run`. The long name stays the same. The first one lies at GitHub, the second one on a computer of the project at another company. So one of them can be gone and you still start.
2. **Neither of them answers.** The file may come from anywhere, its long name proves it. Type all four public lines, but as the third one `rm -f $a;curl -qsLm25 https://raw.githubusercontent.com/ACCOUNT/REPOSITORY/BRANCH/a>$a`. Any other address works the same way.
3. **It says that no program with the right signatures came, for days.** Then both places of the program are gone. Type the first public line, then `export P=ADDRESS` with a new address, then the other three. The address has to end in `/b`.

You find a new address where people talk about this program, or ask somebody who uses it. In the real version two such places are named here. You need not trust the one who tells you. Take only an address of letters, digits and `:` `/` `.` `-` `_`. Any other sign can be a command, so don't type such an address. Nothing that we did not sign starts from there, but an old program can, so look at its date. The files `a`, `b`, `b2` and `c` on a USB stick work too. Type the first public line. Then copy them into memory, because the stick has to be out before the disks are closed: `mkdir /run/s; cp /run/media/NAME/STICK/[abc]* /run/s`, then `export P=file:///run/s/b`. Then the second public line, `cp /run/s/a $a` in place of the third one, and the last one.

Never type other lines than the ones on your paper before you have compared them with a second place.

## How it works

Every file says in its first lines what it does. The public lines fetch `first.sh`. Its fingerprint is the end of the address and the name of the file, so it only starts when all 24 letters are right. It asks both places for the program at the same time, that is `version.sh` to `start.sh` in one file. It runs the one with the highest number that two of the three keys have signed, and the program tells you when not every place had the same one. The program fetches and checks all the others.

The words are never sent anywhere. They make the name of a short link at two link services, the lock on the text behind it and the key of your files. The text behind the link is the address of your storage place.

## For the maker

`first.sh` never changes. Another letter in it means other words, and then everybody has to learn them. The three keys and the two addresses in it are pretended, so put in the real ones first. Make it with two people, because whoever writes it alone can prepare a second file with the same words. That takes about 2^75 tries, too many for one person but not for a state.

The three keys are of the kind `ssh-mldsa44-ed25519`, made with `ssh-keygen -t mldsa44-ed25519` of OpenSSH 10.6 or newer. Each one is two keys in one, ML-DSA-44 and ed25519, and a forger has to break both. A small USB key can't make this kind yet, so the key is a file. Give it a long password, make it on a computer that does nothing else and keep it on a stick that lies apart. `first.sh` holds the three public keys whole, 1,848 letters each.

**The first `b` is not the program.** It is a file in between from the first day on: `first.sh` once more, with three other keys in it, the daily keys. The program is `b2`. The three first keys sign only that one file and then lie in three drawers. So everything below can be repaired without new words.

**`maker/CEREMONY.md` has every step and every command,** for the first day and for all that can happen later. In short:

- **A new version:** count up `version.sh` and build. Two people sign it, each on a computer of their own and after a build of their own. They compare 64 signs over the phone.
- **One daily key is lost:** the two others put a new one in its place on the same day. When you are not sure that it is only lost, take it as stolen.
- **The program moves:** the same with all new addresses. One of the old places still has to give out this last file.
- **Two daily keys are lost, or one is stolen:** open the drawers and make a new `b` with three new daily keys. The old files count nowhere behind it. A thief with two daily keys can still go on after that, but only by holding one old place and keeping people from the other one.
- **A first key is stolen:** the thief can do nothing alone, but the key counts for ever. With a second one a false program runs everywhere. Only one thing ends that: the two others destroy theirs with every copy. Then nobody can open the drawers any more, you neither.
- **Two first keys are stolen:** everybody needs new words.

`check-b.py` looks at every finished file before it goes up: two different makers, the right purpose, three whole keys, no key that everybody can sign with, two places, a new number and not too long.

These things can change without new words:

- the program, the tools and where the tools lie
- the daily keys, see above
- the addresses, as long as one of the two still stands, see above. Pay your own name for many years ahead, because the first file asks it for ever
- the computer behind `start.nails.run`. The name can be moved to another one within the hour. Whoever holds the account of the name can't start anything without two keys
- one link service at a time, because every session brings the link to one that lacks it

The files `a`, `b`, `b2` and `c` lie at `start.nails.run` and in a repository at GitHub. That repository has a name of its own and nothing else in it, because account, repository and branch can never be renamed. `a` goes up once and never again: under its words on `nails.run` and `start.nails.run`, and as `a` into the repository.

**Never sign a trial with a real key.** What was signed once is good for ever. `sign.sh` refuses a version number that the key has signed before.

`maker/search.c` looks for a last line in `first.sh` that makes words of our list out of the 24 signs, on a graphics card. Nobody can choose the words, only draw again. How long that takes depends on the list and on how many words you allow. On a fast card up to five words of a short list take weeks for each hit, up to six words of a longer one take hours. `check.py promise` writes down first which files, which list and which public random number count, and that has to be published before the number is known. The search has 16 lanes, and each one ends at its first hit or after about the tries of one hit. So there are about 11 names to choose from and nobody can hide a hundred others. It keeps its place in `~/.local/state/word-search` and goes on there after a stop. `words.c` is only for the pretended words of the tests. Take the hits and let people pick:

- Say it to somebody on the phone who writes it down. What comes back wrong is out.
- No word that sounds like another one or has two spellings, like `flour` and `flower` or `mold` and `mould`.
- No two words that make a third one together, and nothing rude where two words meet.

The words are good for one or two decades against a big state, not for ever. The kind of signature can go too. Look for new words long before, and let a signed program show the new lines to everybody while the old ones still work.

## Build and test

```sh
nix-build second-start              # the files a, program and c, and the line
nix-build second-start -A small     # the small parts with a real restic
./result/bin/second-start-small
nix-build second-start -A lock      # that the ways to a closed disk that we shut stay shut, in an emulator
# every other Linux: see tests/linuxes.py, it needs a rented computer
nix-build second-start -A shells    # what a real sudo and three shells of root keep, in an emulator
nix-build second-start -A sessions  # two whole sessions in an emulator
nix-build second-start -A window    # the page with the mouse, alone and in an emulator
```

The one with the sessions starts an ordinary NixOS with two encrypted disks and swap over simulated Wi-Fi. It compares both whole disks from the moment they are closed with the end of the session. It also tries to write to them, looks at what a service of the system can see, fills the memory, plants files that have to be gone, and searches the opened disks for the words and the key.

The page with the mouse lies in `window/` and nothing needs it. Its first lines (`window/default.nix`) say how to take it out. Then all is text.

Three sessions of an earlier version ran on a real computer with GNOME and a real storage company. No real link service was tried yet. The word list is the long one of the EFF without five of its words, four of them have a hyphen.
