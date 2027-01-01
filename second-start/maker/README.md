# For the makers

This page is for the people who sign the program and run its places. How to use it stands in [../README.md](../README.md).

`first.sh` never changes. Another letter in it means other words, and then everybody has to learn them. The three keys in it are only for tests, so put in the real ones first. Make it with two people, because whoever writes it alone can prepare a second file with the same words. That takes about 2^75 tries, too many for one person but not for a state.

The three keys are of the kind `ssh-mldsa44-ed25519`, made with `ssh-keygen -t mldsa44-ed25519` of OpenSSH 10.6 or newer. Each one is two keys in one, ML-DSA-44 and ed25519, and a forger has to break both. A small USB key can't make this kind yet, so the key is a file. Give it a long password, make it on a computer that does nothing else and keep it on a stick that lies apart. `first.sh` holds the three public keys whole, 1,848 letters each.

**The first `b` is not the program.** It is a file in between from the first day on: `first.sh` once more, with three other keys in it, the daily keys. The program is `b2`. The three first keys sign only that one file and then lie in three drawers. So everything below can be repaired without new words.

**`CEREMONY.md` has every step and every command,** for the first day and for all that can happen later. In short:

- **A new version:** count up `version.sh` and build. Two people sign it, each on a computer of their own and after a build of their own. They compare 64 signs over the phone.
- **One daily key is lost:** the two others put a new one in its place on the same day. When you are not sure that it is only lost, take it as stolen.
- **The program moves:** the same with all new addresses. One of the old places still has to give out this last file.
- **Two daily keys are lost, or one is stolen:** open the drawers and make a new `b` with three new daily keys. The old files count nowhere behind it. A thief with two daily keys can still go on after that, but only by holding one old place and keeping people from the other ones.
- **A first key is stolen:** the thief can do nothing alone, but the key counts for ever. With a second one a false program runs everywhere. Only one thing ends that: the two others destroy theirs with every copy. Then nobody can open the drawers any more, you neither.
- **Two first keys are stolen:** everybody needs new words.

`check-b.py` looks at every finished file before it goes up: two different makers, the right purpose, three whole keys, no key that everybody can sign with, at least two places, a new number and not too long.

These things can change without new words:

- the program, the tools (`c`), Tor (`t`, which only those fetch who choose it) and where they lie
- a new Tor: when it gets a safety update, everybody needs a new version of ours. Read the announcements of the Tor Project, there is one about every two months
- the daily keys, see above
- the addresses, as long as one of the three still stands, see above. Pay your own name for many years ahead, because the first file asks it for ever
- the computer behind `start.nails.run`. The name can be moved to another one within the hour. Take the list of the links along, see below. Whoever holds the account of the name can't start anything without two keys
- one link service at a time, because every session brings the link to one that lacks it. Who had no session between two such changes loses the way to the files, so take the list along then too, into a folder of the same name

The first file, `b`, `b2`, `c` and `t` lie at `start.nails.run` and in two repositories, one at GitHub and one at GitLab. They have a name of their own and nothing else in them, because account, repository and branch can never be renamed. The one at GitLab has to be public, and its branch `main` too. The first file is `a` after building. It goes up once and never again, under its words on `nails.run` and `start.nails.run` and into both repositories.

**The two link services** are the same file at two companies, under two names that can't be lost together. GitHub can't run it. Any web host with PHP 8 and its SQLite can. Take one with something like nginx in front that takes a whole question before PHP starts. At any other one about 20 slow connections stop the service for everybody.

1. Put `../links/index.php` into a folder of the website, `links` at the first company and `links2` at the second. The address with the last `/` stands in `addresses.sh`. The name of the folder is a part of every name in the list. So two services never have the same one, or one of them could put false links into the other. A list that moves only works in a folder of the same name.
2. Type this twice. The second time 276 zeros come back: `curl -fd $(printf %0304d 0) https://NAME/links/`
3. That made the list, the file `.htlinks` beside the folder of the website. At the second company it is `.htlinks2`, also in the two commands below. Look that no other website of yours gives out the folder where it lies.
4. Switch off both logs of the web host, the one of the visits and the one of the faults.

Ask once a month with `curl -fd $(printf %028d 0) https://NAME/links/`. When no zeros come back, the list is lost. The sessions fill a new one again, but only for people who have one.

So make a copy every week and before every move. Type this in the folder of the list and fetch the file `.htcopy`. An ordinary copy of the list can lose names when a new one comes in meanwhile, and the daily copies of the web host can have the same fault. The copy never gets smaller. When it is smaller than the one of last week, names are lost or you are in the wrong folder.

```sh
umask 077; rm -f .htcopy; php -r "(new PDO('sqlite:.htlinks'))->exec(\"VACUUM INTO '.htcopy'\");"
```

At a new place do the four steps first. Then this puts everything from the copy into the list there, and nothing that is in it already gets lost:

```sh
php -r "(new PDO('sqlite:.htlinks'))->exec(\"ATTACH '.htcopy' AS old; INSERT OR IGNORE INTO links SELECT * FROM old.links\");"
```

Never delete the list or a name in it, because it can be the only way to somebody's files. A name takes about 370 bytes. When the list grows by 30 MB a day somebody floods it. At 4 GB it takes no new names. A flood needs about two months for that, and the number stands in the file.

**Never sign a trial with a real key.** What was signed once is good for ever. `sign.sh` refuses a version number that the key has signed before.

`search.c` looks for a last line in `first.sh` that makes words of our list out of the 24 signs, on a graphics card. Nobody can choose the words, only draw again. How long that takes depends on the list and on how many words you allow. On a fast card up to five words of a short list take weeks for each hit, up to six words of a longer one take hours. `check.py promise` writes down first which files, which list and which public random number count, and that has to be published before the number is known. The search has 16 lanes, and each one ends at its first hit or after about the tries of one hit. So there are about 11 names to choose from and nobody can hide a hundred others. It keeps its place in `~/.local/state/word-search` and goes on there after a stop. `words.c` is only for the pretended words of the tests. Take the hits and let people pick:

- Say it to somebody on the phone who writes it down. What comes back wrong is out.
- No word that sounds like another one or has two spellings, like `flour` and `flower` or `mold` and `mould`.
- No two words that make a third one together, and nothing rude where two words meet.
- No first word that begins a name in `/run`, like `boot`, `current`, `console`, `cups`, `snap` or `need`. The star in the last line finds that too, and then everybody reads an error in every session.

The words are good for one or two decades against a big state, not for ever. The kind of signature can go too. Look for new words long before, and let a signed program show the new lines to everybody while the old ones still work.

## How it works

Every file says in its first lines what it does. The public lines fetch `first.sh`. Its fingerprint is the end of the address and the name of the file, so it only starts when all 24 letters are right. It asks all three places for the program at the same time, that is `version.sh` to `start.sh` in one file. It runs the one with the highest number that two of the three keys have signed, and the program tells you when not every place had the same one. The program fetches and checks all the others.

The words are never sent anywhere. They make the names at two link services, the lock on the text under it and the key of your files. The text is the address of your storage place. A link service is the one small file `links/index.php`. It gives the text to anybody who knows the name. It never changes a text and never tells which names there are.

The signature of the program is of a new kind that is made to hold against quantum computers. `ssh-keygen` knows it since OpenSSH 10.6 of October 2026, and no old kind counts in its place. NixOS 26.05 has it with its updates, and NixOS 26.11 from the start. On a Linux with OpenSSH 10.0 to 10.5 `openssl` checks the same signature, both halves of it, and it needs version 3.5 for that. Debian 13 and Ubuntu 26.04 do it this way. What the halves are signed over stands in RFC 10073 and in `PROTOCOL.sshsig` of OpenSSH. On every newer one `openssl` is never asked, also when it takes the kind out one day. Where neither can do it nothing starts.

## Build and test

```sh
nix-build second-start              # the files a, program and c, and the line
nix-build second-start -A small     # the small parts with a real restic
./result/bin/second-start-small
nix-build second-start -A links     # the link service with a real PHP
./result/bin/second-start-links
nix-build second-start -A lock      # that the ways to a closed disk that we shut stay shut, in an emulator
sh second-start/tests/linuxes.sh docker.io/library/archlinux   # the public lines on another Linux, as root
nix-build second-start -A shells    # what a real sudo and three shells of root keep, in an emulator
nix-build second-start -A sessions  # two whole sessions in an emulator
nix-build second-start -A laptop.sessions && sudo ./result/bin/second-start-laptop arch   # or fedora, debian, ubuntu, fedora44, debian13, ubuntu2604
nix-build second-start -A window    # the page with the mouse, alone and in an emulator
```

The one with the sessions starts an ordinary NixOS with two encrypted disks and swap over simulated Wi-Fi. It compares both whole disks from the moment they are closed with the end of the session. It also tries to write to them, looks at what a service of the system can see, fills the memory, plants files that have to be gone, and searches the opened disks for the words and the key. When the laptop is off, it searches its memory too. It ran the same way on Arch Linux, Debian 13 and sid, Ubuntu 26.04 and 27.04 (ext4) and on Fedora 44 and 45 (btrfs, SELinux), all in an emulator and with a text login.

The page with the mouse lies in `window/` and nothing needs it. Its first lines (`window/default.nix`) say how to take it out. Then all is text.

Two sessions of the version before this one ran on a real computer with NixOS and GNOME, with the real addresses, both link services at their real web host and a real storage company. They went over the cable, and a script pressed the keys. No person outside of the project has tried it yet.

The word list is the long one of the EFF without five of its words, four of them have a hyphen.
