# Second start

Your own Linux, a second time, for one session. You type three public lines and click "Power off". The laptop closes its disks and starts the same system again in its memory. Five words bring your hidden files from the internet, and at the end they go back there. No hidden file and no program of ours is written to the disks.

**This is a test version, so use made-up files only.** It runs on NixOS, Arch Linux, Fedora 44 and 45, Debian 13 and sid, Ubuntu 26.04 and 27.04, and Linux Mint 27. On a real computer it ran only with NixOS so far. When a laptop does not fit, it says so and changes nothing.

Read this on your phone in a private window. The laptop starts again in the middle, and its browser writes the name of this page to the disk. Deleting the history helps only a little.

## What you lose

[LOSSES.md](LOSSES.md) has all of them. Part one takes 7 minutes.

- Secret files that are on this laptop already stay on its disk. A search of the whole disk can perhaps find them even after you delete them.
- If you lose the five words, your files are gone. Whoever has the words has your files, also when they force you to tell them.
- Without internet there are no hidden files. If it is gone at the end, you lose what came after the last save.
- Your router and your internet provider see the name `nails.run` at every session. Without Tor they also see your storage company and which websites you open. Tails always uses Tor, here you choose it each time. A VPN that is on every day hides all of this from them.
- Your normal system writes down that you became administrator shortly before you switched off, also when you only look around. Whoever reads that can count such days.
- Whoever watches sees the laptop come back after "Power off" and ask for five words.
- Two of the three people who hold our keys can together send a bad program to everybody, and nobody would see it.
- A program that already spies on your normal system reads along here too. Tails starts a Linux of its own from a stick and is better there.

## Before you begin

- On Ubuntu and Debian type `sudo apt install curl` in a terminal, because the public lines need it.
- If you have a VPN or proxy program, read [LAPTOP.md](LAPTOP.md). Many write `nails.run` into a log on your disk.
- Without Tor your storage company knows where you are. If somebody could ask it about you, use Tor, but not where Tor itself is watched or forbidden. Read [TOR.md](TOR.md) now then, because Tor has to be on before the setup.
- Take an hour in which nobody comes in. You will make a mailbox and a free account at a storage company. If you stop halfway you begin again with new words.
- Have the password of your Wi-Fi ready for when the laptop starts again.
- You can look around first and type `stop` in step 9. Then everything is forgotten at "Power off".

## The three public lines

Write `sudo -i`, `sh` and below them these three lines on paper, and type them from there. **Never copy them** and never keep them in a file or a shortcut (alias), because then they stand on the disk. The paper is no secret, but it shows that you use this.

   ```sh
   export HISTFILE=
   cd /run && curl -qsO https://nails.run/cocoapasturempnrrcfuatls
   b2sum -l96 cocoa* | tr 0-9 l-u | xargs -L1 sh
   ```

`l` is the small letter L and `|` the upright bar. The number 1 stands only in `-L1`, and `-qsO` ends with the big letter O. The long name has no number and no blank in it.

A false page could show false lines. So compare your paper once with somebody who uses this, or at least with this page on another device.

## The first session

1. Save your open work, close big programs and plug in the charger.
2. Open the ordinary terminal of your desktop, never the one of VS Code, Warp or tmux. Those can write what you type to the disk.
3. Type `sudo -i` and press Enter, then your password and Enter. Nothing or only stars show. If nothing asks for the password, don't type it. If you are not allowed, see [LAPTOP.md](LAPTOP.md).
4. Type `sh` and press Enter. The line now ends with `#`. If it ends with `$`, close the window and start again.
5. Type the three lines. Compare each one before you press Enter, because one wrong sign in the last line can start a false file. The first two show nothing. If a text appears there, don't do what it says and go to the end of this page.
6. Wait for "Ready", on a slow Wi-Fi some minutes. Most desktops then ask if the laptop should switch off. Click Power Off or Shut Down, because Enter can mean no there. When no question comes, click "Power off" yourself within ten minutes.

   ![The question of GNOME. Cancel has the ring, so click Power Off](pictures/power-off.png)
7. A page asks for five words. You have none yet, so click "First time here?". If you want Tor, click "Tor: no" before that. When the page is only text, as always on Fedora, type `new` and press Enter.

   ![Our page with five boxes for the words, and below them the buttons for the net, for Tor and for the first time](pictures/words.png)
8. Log in as always. **When the laptop starts without our page, it is your normal system,** and everything you write there stays on the disk. Only the hidden session has the folder "Normal files" in your home.
9. The setup opens by itself and says every step. When you don't see it, look behind the other windows, or open a terminal and type `sh /run/setup`.
   - Write the five words on a second paper, and below them the login name that stands there and later your new mail address. Whoever finds this paper can open your files. Destroy it when you know all of it, and always before you cross a border.
   - Take a name for the mailbox that says nothing about you and a password of its own. Let the browser keep that password, it is saved with your files. The storage company can't read them. It asks for a first name, and yours is not needed.
   - Never give your own phone number or your usual mail address. If a mail company wants one, take another company. When the browser offers that you sign in to it, say no.
   - Copying is fine here. In the setup right-click for Copy and for Paste, because Ctrl C and Ctrl V don't work there.
   - If somebody comes, hold the power button until the screen is dark.
10. Wait for "Done". Before that nothing is saved. Then write the three points of "Copy this part" from [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md) on the paper with the three lines. Read the next part before you work.
11. Click "Power off" and stay with the laptop until it is off. It shows "Saved" with a date. Remember the date. If it says that something is missing, read it and press Enter. When you switch the laptop on again your normal system starts.

    ![Our last page says "Saved" with a day and a time](pictures/saved.png)

## While you work

- **If somebody comes, hold the power button until the screen is dark.** You lose what came after the last save. Stay with the laptop for a minute, because its memory keeps things for some seconds. A short press only asks if the laptop should switch off, and your files stay on the screen. Closing the lid does not help either. GNOME only locks the screen, and KDE only makes it dark until somebody opens the lid.
- Everything in your home is saved every five minutes, for example Documents and Desktop. What you change outside of your home is forgotten.
- A message comes when a save fails, and another one when all is saved again. Repair the Wi-Fi before you click "Power off". After that only a network cable helps.
- Never sign in to the sync of your browser, or to any account that you use in your normal system too. What you open here can go to its disk that way.
- You can read your normal files in the folder "Normal files" and you can't change them.
- Your programs start like new. [NEW-WORDS.md](NEW-WORDS.md) brings your old settings along. It also has a second storage place, and new words when somebody saw yours.

## Every other session

1. Do steps 1 to 6 again. The lines stay the same until the real version comes with other ones.
2. Type your five words. On the page the first letters of each are enough, on the text screen type them whole. If it says that the program is old, don't type them. Switch off and try another Wi-Fi, because somebody may keep a newer one from you.
3. The page shows when you last saved. When the date is right press Enter, log in and work. If you saved later than that, switch off and try another Wi-Fi. If you go on with old files, your next save takes the place of the newer ones.
4. Click "Power off" and stay until the laptop is off. If it says "Not saved yet" it tries again until it works. If you give up there twice, everything after your last save is gone.

Your words work on every laptop with one of these Linuxes, also on that of a friend. When your login name is another one there, click "Another login name" after the first try and type the one from your paper.

## When a line goes wrong

Press Ctrl C, then Enter, and look that `#` stands there. Compare sign by sign with your paper and type **all three lines** again. When `$` stands there or Ctrl C does not help, close the window and begin with step 2. Never press Ctrl \, because that can write the line to your disk. When a long name and "No such file" come, never type that name.

On NixOS, Arch Linux and Fedora the arrow key up brings the lines back. Press it until `export HISTFILE=` stands there, look at the line and press Enter. Do the same for the second line and for the third. Repair what is wrong before you press Enter. On the others the key only writes odd signs.

[WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md) says what each text means, where `|` is on your keyboard and what to do when it stays like this.
