# Second start

Your own Linux, a second time, for one session. You type five short lines, click "Power off" and the laptop starts the same system again in its memory. Your disks are closed by then. Five words bring your hidden files from the internet, and at the end they go back there. No hidden file and no program of ours is written to the disks of the laptop.

This is a test version for NixOS, Arch Linux, Fedora 45, Debian sid and Ubuntu 27.04. Use it with made-up files only. Its keys and its long name are thrown away later, so the lines on your paper are only good for this test. Real files have to wait for the real version.

## What you lose

These are the big ones. [LOSSES.md](LOSSES.md) has all of them.

- Secret files that lie on this laptop already stay on its disk. Copying them into the hidden session does not take them away there. When you delete them in your normal system, somebody who searches the whole disk can perhaps still find them.
- If you lose the five words, your files are gone and nobody can help you. Whoever has the words has your files.
- Nothing is saved until the setup says "Done".
- Without internet there are no hidden files in that session. When it stays away at the end, you lose what came after the last save.
- Your router and your internet provider see the name `nails.run` at every session, then the name of your storage company and which websites you open. Tails sends all of that through Tor and this program doesn't. A VPN that is on every day hides it from them, see "With a VPN" below.
- The log of your normal system says that you became administrator shortly before you switched off, also when you only look around. No name of ours, no address and no hidden file stands there, but somebody who reads it can count such days.
- Whoever watches sees the laptop come back after "Power off", with a page that asks for five words.
- Never sign in to the sync of your browser in the hidden session. The pages that you open there go to your normal browser too, and so onto the disk. The same is true for every other account that you use on both sides.
- If a program on your normal system already spies on you, it reads along here too, because it is the same Linux. Tails starts a Linux of its own and is better there.
- Everything you do has to fit into memory. The hidden home gets up to 45 % of it.
- On Arch Linux, Fedora, Debian and Ubuntu it ran so far only in an emulator with a text login, never on a real computer. Every Linux that is not named here is refused, also their relatives like EndeavourOS or Linux Mint, and nothing is changed then.
- Three people of the project hold a key each. Two of them together can send a bad program to everybody, and nobody would see it.

## What you need

You need

- NixOS 26.05 or newer, Arch Linux, Fedora 45, Debian sid or Ubuntu 27.04, on a PC with a 64 bit processor and 2.6 GB of memory. Ubuntu 27.04 comes out on 22 April 2027, and we tried a version from before that day. Ubuntu 26.10 and older ones are refused. On 26.10 the text gives a wrong reason, the internet or the signatures, but it is OpenSSH, which is too old there
- OpenSSH 10.6 or newer (`ssh -V` shows it), NetworkManager, `curl` and `tar`
- disks with ext4 or btrfs, which may be locked with LUKS. RAID, ZFS, thin volumes and one btrfs on two disks do not work
- a home below `/home`
- no other locked disk open. An ordinary second disk is fine when it stands in `/etc/fstab`, and a stick has to be out
- `boot.crashDump` or `kdump` switched off, because it writes the memory to a disk when Linux crashes. On most laptops with Ubuntu it is on by itself, and `sudo systemctl disable --now kdump-tools` switches it off for good

When the home has a locked disk of its own, its line in `/etc/crypttab` may need the word `x-initrd.attach`. Big files wait online from Linux 6.5 on, with an older one all files come before the login.

Show this list to the person who set up your laptop. The program looks at most of it too, says what does not fit and changes nothing.

## Before you begin

- Your browser writes the name of this page into its history on the disk. So read it on another device in a private window. If you opened it on this laptop, delete it from the history, but somebody who searches the whole disk can perhaps still find it.
- The laptop starts again after step 3. Have the other steps on the other device or on paper, and the page [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md) too.
- Many VPN and proxy programs write every address into a log on your disk. Then `nails.run` stands there too. If you have such a program, ask the person who set up your laptop to switch its log off. [LOSSES.md](LOSSES.md) says how for some of them. If nobody can tell you, expect that the name is kept.
- Some laptops keep a list of every start outside of the disk, ThinkPads for example. No program can stop that, see [LOSSES.md](LOSSES.md).
- Type every line and never copy one, because the desktop can write that to the disk. Switch off a keyboard helper that learns your words. Take the ordinary terminal of your desktop. Konsole and QTerminal are fine as long as their scrolling is not unlimited. Never take the one of VS Code, Warp or a tmux that saves its windows, because they write what you type to the disk.

You can look around before you decide anything. Do steps 1 to 5 and type `stop` in the setup. The desktop works, and at "Power off" everything you did there is forgotten.

## The first session

1. Save your open work, close big programs and plug in the cable. Then open the terminal, the program for typed commands. Type `sudo -i` and press Enter. Type your password and press Enter again. Nothing or only stars show while you type it. If it says that you are not allowed, stop and ask the person who set up your laptop.

   Then type `sh` and press Enter. The line now begins or ends with `#`. If it ends with `$`, close the window and start again.
2. Now come three lines. They are the same for everybody, so the program calls them "the public lines". Before you type them for the first time, compare all three with a second place, a friend who uses this or another website. A false page could show false lines.

   ```sh
   export HISTFILE=
   cd /run && curl -qsO https://nails.run/fundpeelfeesounoqllobfud
   b2sum -l96 fund* | tr 0-9 l-u | xargs -L1 sh
   ```

   `l` is always the small letter L. The number 1 stands only in `-L1`. The long name has no number and no blank in it. `-qsO` ends with the big letter O. One wrong sign in the last line can start a false file. So compare each line with the page, sign by sign, before you press Enter.

   The first two lines show nothing, and after a moment `#` comes back. If any text appears there, do not do what it says and type all three lines again. After the third one you read "Looking for the program", then "Version" with a date, "Fetching the tools" and "Ready". On a slow Wi-Fi nothing moves for some minutes, because the tools are 8 MB.

   Keep the three lines on paper. They are no secret, but the paper shows that you use this.
3. After "Ready" GNOME and KDE ask by themselves if the laptop should switch off. Say yes. GNOME does it without an answer after 60 seconds and KDE after 30. On any other desktop click "Power off" within ten minutes. Later it only switches the laptop off. After "Ready" this terminal is used up, so another try begins with step 1 in a new one. "Restart" is an ordinary restart.
4. A page asks for five words. You have none yet, so click "First time here?". Mouse and keyboard both work. When this laptop can't draw the page you get the same as text on dark green. Then type the short word that stands before each answer, here `new`.
5. Log in as always. **After every login look for the folder "Normal files" in your home.** Only the hidden session makes it. If it is missing you are in your normal system, and everything you write stays on the disk. In the first session the desktop is also plain dark green with GNOME, KDE Plasma, Xfce, MATE and LXQt. What you change there later stays.

   The setup opens by itself. When it does not, open a terminal and type `sh /run/setup`.
6. It shows five words like `tulip-agency-gullible-unusual-ajar`. Press Enter to take them, or type `new` for five others. Take one of the first, because the nicest of a hundred is easier to guess.

   Write the five words on paper, and below them the login name that the setup shows. On another laptop you need both, and it has to run a Linux that this program knows. Whoever finds this paper can open your files. Learn the words before you cross a border and destroy the paper then. If you forget the words your files are gone. Then type the words once from memory.
7. Open the browser and make a new mailbox, for example at proton.me or tuta.com. Take a name that says nothing about you and a password of its own. Then make an account at borgbase.com, which is free up to 10 GB and wants no card. The password that the setup shows is for borgbase.com. A mail comes with a link. Click it and log in. That company keeps your files and can't read them.
8. At borgbase.com click "New Repository", type any name, choose the format Restic and click "Add Repository". This is the place for your files. Now copy the address that begins with `rest:` and paste it into the setup with a right click. Copying is fine here. A second company can come at any time after "Done", see [NEW-WORDS.md](NEW-WORDS.md).
9. Wait for "Done". Work. `stop` ends the setup before that, then the words on the paper are worth nothing.
10. Click "Power off" and stay with the laptop until it is off. It shows "Saved" with a date. Remember the date for the next session. Then it empties its memory and switches itself off, which takes some seconds. If it says that something is missing, read it and press Enter. When you switch the laptop on again your normal system starts.

## When a line goes wrong

There is one rule. Press Ctrl C, then Enter, look that `#` stands there, compare your paper sign by sign and type **all three public lines** again. That also repairs a slip in `export HISTFILE=`, which the computer does not tell you. When Ctrl C does not help or `$` stands there, close the window and begin again with `sudo -i`. Never press Ctrl \, because then Linux can write the line into the log on your disk.

What each sign is:

- The first word of the long name stands in the last line too. This version is for tests, so only the beginning of the name is words: fund, peel, fees, and then twelve odd letters.
- `-qsO` has no `J`. `0-9` begins with the number 0.
- `|` is the upright bar: Shift and \ on a US keyboard, AltGr and < on a German one, AltGr and 6 on a French one, AltGr and 1 on a Spanish one. Let go of AltGr before you type the blank behind it, or it can be a false blank that looks the same.

What you see and what helps:

- **`sudo -i` does not ask for a password:** never type it then, or it can stay on the disk. After `sh` a name or a folder still stands there: type `sh` again. Never leave out the `sh`, because the shell of root can keep every line on the disk.
- **The second line writes a text:** a sign is wrong, often a blank inside the long name. The text can come from a stranger.
- **The second line hangs for half a minute:** use the rule, best in another Wi-Fi. When it hangs again take the other place, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md).
- **"Looking for the program" does not come:** it has not started. Use the rule. After "Looking for the program" do what the screen says. When one of the two places is silent it takes about a minute.
- **"No such file"** (in the language of your system) and nothing more: look at the name before it. Below "Ready" it belongs to an earlier try and means nothing.
  - **`fund*`:** nothing came from the internet, or the second line has a slip. Compare that one first. Then open a web page in the browser, because some Wi-Fis want a login there first. Look at the clock of the laptop. Take another Wi-Fi. Then take the other place, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md).
  - **A long name:** a wrong file came, or a line has a slip. Never type that name. It can be the name of a false file and would start it. Compare once more. When it comes again, take the other place. After a wrong file the same name also comes when the internet is away, so look at the Wi-Fi too.
- **You give up before "Ready":** press Ctrl C, type `export HISTFILE=` once more, look at every letter and then close the window. When it was looking for the program, wait half a minute before you switch off, or the log can name `curl`. Never type the lines in a second terminal while the first one still works or hangs.

## While you work

Everything in your home is saved, for example Documents and Desktop. Only the folder `.cache` is not. What you change outside of your home is forgotten. It saves by itself every five minutes. If a save fails, a message comes on the desktop and in every text terminal, and another one when all is saved again.

Your normal files are in the folder "Normal files". You can read them there and you can't change them.

The hidden home begins empty, so your programs start like new. These lines bring the settings of your normal desktop and shell along, once. What you change later in the normal system does not follow. Everything in these settings comes along, also a password that you wrote there.

```sh
XDG_CONFIG_HOME="$HOME/Normal files/.config" dconf dump / | dconf load -f /   # GNOME
cp -rL ~/"Normal files"/.config/fish ~/.config/                               # fish
```

The first one also brings your normal background. Choose another one, so that you always know where you are.

## Every other session

1. Save your open work, close big programs and plug in the cable. Do steps 1 to 3 again. The lines are the same every time. New versions come by themselves.
2. Look at the date of the program. The page warns you when it is 90 days old or older. Then switch off and try another Wi-Fi before you type the words, because somebody may keep a newer one from you. Type your five words. The first letters of each are enough on the page, on the text screen type them whole.
3. The page shows when you last saved. If you saved later than that, these are old files. Switch off there and try another Wi-Fi. If you go on with old files, your next save takes the place of the newer ones. When the date is right press Enter and log in. With two storage places, when one of them does not answer, you say yourself if the date is right.
4. Look for the folder "Normal files", then work.
5. Click "Power off" when you are done and stay until the laptop is off.

If only your desktop knows the password of the Wi-Fi, our screen asks for it first. All other ways stand on each page, like another Wi-Fi, another keyboard or "Switch off". "Open an older save" is the last way when the newest one does not come. Everything you did after that save is missing then. If it says "Not saved yet" it tries again until it works. If you give up there twice, everything after your last save is gone. If one file can't be read, "Save everything else" does so.

A second storage place, or new words when somebody saw yours: [NEW-WORDS.md](NEW-WORDS.md).

## With a VPN

A VPN of your normal system works in the hidden session too, until the last save is done. It has to be on every day. If it only runs on the days of a session it shows exactly those days.

If the VPN was on when you typed the lines, our page waits for it before it sends anything. If it does not come you read "Your VPN is not there" and can look again or take "Go on without it".

The VPN company then sees what your internet provider saw before. For a website that must not know you, use Tor Browser. We have not tried it in a hidden session yet. [LOSSES.md](LOSSES.md) has what a VPN can't do and where it is a danger.

The people who sign and host this find their part in [maker/README.md](maker/README.md). How it works stands there too.
