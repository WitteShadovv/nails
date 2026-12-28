# Second start

Your own Linux, a second time, for one evening. You type four short lines, click "Power off" and the laptop starts the same system again on top of memory. Your disks are closed by then. Five words bring your hidden files from the internet, and at the end they go back there. No hidden file and no program of ours is written to the disks of the laptop.

This is a test version for NixOS. The addresses in it are pretended, so it works in the tests and nowhere else yet.

## What you lose

- If you lose the five words, the files are gone. Nobody can help you.
- Whoever has your five words has your files.
- Three keys can sign a new version, and two of them have to. Whoever steals two of them can send a bad program to everybody, and nobody sees it.
- An old version of the program stays genuine, so somebody can send it to you again. The red screen says how old it is and warns you every evening when you had a newer one before.
- On a laptop with another login name the five words need the old login name too. Type `login` before the words, every time.
- Without internet there are no hidden files that evening.
- When both places of the program are gone for good, everybody has to learn a new number.
- What you wrote after the last save is lost when the internet stays away at the end. The same happens when you hold the power button.
- Your normal system keeps some marks. Its log says that you became administrator, that a terminal received about 20 MB more than usual and that it used more memory. No program name, no address and no hidden file stands there.
- If you mistype `HISTFILE=` the lines after it stay in the history of root. Look at it before you go on. If you mistype `cd /run` the first file lies on your disk for a moment.
- The history of your own terminal keeps `sudo bash`, like every other line that you type there.
- Somebody who watches sees the laptop come back after "Power off", with a dark red screen.
- The storage company, the link services and your internet provider see when you use it.
- Everything that always runs in your normal system runs in the hidden session too, like a VPN or a file sync, and it shows that the laptop is on. A backup that runs all the time would take the hidden files along, so switch it off first. Timers rest, so a backup by the clock does not run. Your own timers rest too.
- If the laptop sleeps to disk between "Ready" and "Power off", our program goes to the disk with everything else.
- The hidden session has no swap and no sleep. It can not open a locked USB stick, and it can only read an ordinary one.
- Someone who has full rights in the hidden session and knows Linux well can get around the lock on the disks. Ordinary commands and programs can't.
- Everything you do has to fit into memory. The hidden home gets up to 60 % of it and all the rest up to 60 % too. When both are full the laptop stands still and only the power button helps.
- Big files take long. 1 GB needs several minutes to come and to go.
- A file that you delete stays in the older saves for several weeks, and longer when you use this rarely.
- When the storage place is full, all old saves but the last are deleted there.
- The folder `.cache` in the hidden home is not saved. Programs keep only copies there.
- A file that you are not allowed to read, for example one made with `sudo`, is not saved. It tells you.
- Two laptops with the same words at the same time can harm each other's saves.
- An old save can only be recognized by its date. Look at it every time.

It needs NixOS 26.05 or newer with ext4 disks, NetworkManager, `ssh-keygen`, 2.6 GB of memory and a PC with a 64 bit processor. The disks may be locked with LUKS. RAID, ZFS and thin volumes do not work.

## The first evening

1. Open a terminal and type `sudo bash`, then your password.
2. Type the four public lines. `nix-build second-start && cat result/line` shows them, and they look like this:

   ```sh
   HISTFILE=
   cd /run
   curl -LO https://l1.example/16201728133418142010
   sh ./`b2sum 1* -l80`
   ```

   The number is always the same. You can remember it as five years: 1620, 1728, 1334, 1814 and 2010. Compare it with a second place this one time, a friend or a paper. From then on the computer compares it. When one digit is wrong or the file is a false one, you read "No such file or directory" and nothing has run. Without internet you read "Is a directory". Then type the last two lines again.

   When `l1.example` does not answer, take `l2.example` with the same number.
3. Wait for "Ready" and click "Power off". You have ten minutes. "Restart" is an ordinary restart.
4. A dark red screen asks for five words. You have none yet, so type `new`.
5. Log in as always. Open a terminal and type `sh /run/setup`.
6. It shows five words like `tulip-agency-gullible-unusual-ajar`. Press Enter to take them, or `n` and Enter for five new ones. Do not look for the nicest of a hundred, that makes them easier to guess. Write them and your login name on paper until you know them. Then type the words once from memory.
7. Make a mailbox and an account at a storage company that offers a restic repository over https. The screen shows a password for the account. Paste the address of the repository.
8. Paste a second address from another company, or press Enter.
9. Wait for "Done". Work. `x` ends the setup before that, then the words on the paper are worth nothing.
10. Click "Power off" and wait for "Saved".

It saves by itself every five minutes. If a save fails, a message comes on the desktop and in every text terminal. Your normal files are in the folder "Normal files". You can read them there and you can't change them.

## Every other evening

1. Do steps 1 to 3 again. The lines are the same for everybody and never change. New versions come by themselves.
2. Look at the date of the program, then type your five words with the hyphens. Blanks work too.
3. Look at the date of the last save, press Enter and log in.
4. Click "Power off" when you are done and wait for "Saved".

If only your desktop knows the password of the Wi-Fi, the red screen asks for it first. There `x` switches off, `w` takes another Wi-Fi and `k` another keyboard. If the newest save does not come, `old` brings the one before it. If it says "NOT SAVED YET" it tries again until it works. `off` gives up.

`sh /run/setup move` changes the storage place. The words stay the same.

## How it works

Every file says in its first lines what it does. The public lines fetch `first.sh`. Its fingerprint is the number in the link and the name of the file, so it only starts when all 20 digits are right. It fetches the program, that is `version.sh` to `start.sh` in one file, and runs it when two of the three keys have signed it. The program fetches and checks all the others.

The words are never sent anywhere. They make the name of a short link at two link services, the lock on the text behind it and the key of your files. The text behind the link is the address of your storage place.

## For the maker

`first.sh` never changes. Another letter in it means another number, and then everybody has to learn it. The three keys and the two addresses in it are pretended, so put in the real ones first. A key can also live in a small USB key (`ssh-keygen -t ed25519-sk`). The first file takes a signature that was made without a touch too, so plug it in only while you sign. A key can't be replaced later. When one is lost the other two still sign.

When two keys are lost or stolen everybody needs a new number. So say on the first day at which two places a new one would stand, and that nobody should take one that stands at a single place only.

These things can change without a new number:

- the program, the tools and where the tools lie
- the link service. The same number has to stand at another one, so make both links on the first day, to two places

For every version count up `version.sh` and build. Then two people sign it, each on a computer of their own and after a build of their own:

```sh
nix-build second-start
sh second-start/maker/sign.sh KEY result/program > 1.sig
cat 1.sig 2.sig result/program > b
```

Put `a` and `c` from `result` and this `b` on the net. Upload `c` before `b`.

**Never sign a trial with a real key.** What was signed once is good for ever. `sign.sh` refuses a version number that the key has signed before.

`maker/number.c` looks for a last line in `first.sh` that makes a number out of the 20 signs, one that begins with 1 and can be read as five years. A laptop finds one in about half a minute.

## Build and test

```sh
nix-build second-start              # the files a, program and c, and the line
nix-build second-start -A small     # the small parts with a real restic
./result/bin/second-start-small
nix-build second-start -A shells    # what a real sudo and three shells of root keep, in an emulator
nix-build second-start -A evenings  # two whole evenings in an emulator
```

The one with the evenings starts an ordinary NixOS with two encrypted disks and swap over simulated Wi-Fi. It compares both whole disks from the moment they are closed with the end of the evening. It also tries to write to them, plants files that have to be gone, and searches the opened disks for the words and the key.

Nothing here was tried with a real storage company or a real link service yet, and no whole evening under a graphical desktop. The word list is the long one of the EFF without five of its words, four of them have a hyphen.
