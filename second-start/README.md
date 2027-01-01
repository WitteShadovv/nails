# Second start

Your own Linux, a second time, for one session. You type five short lines, click "Power off" and the laptop starts the same system again in its memory. Your disks are closed by then. Five words bring your hidden files from the internet, and at the end they go back there. No hidden file and no program of ours is written to the disks of the laptop.

**This is a test version, so use made-up files only.** Its keys and its long name are thrown away later. The lines on your paper are only good for this test.

It runs on NixOS, Arch Linux, Fedora 44 and 45, Debian 13 and sid, Ubuntu 26.04 and 27.04, and Linux Mint 27. On a real computer it ran only with NixOS so far, on the others in an emulator. Show [LAPTOP.md](LAPTOP.md) to the person who set up your laptop. The program looks at most of it too, says what does not fit and changes nothing.

## What you lose

These are the big ones. [LOSSES.md](LOSSES.md) has all of them.

- Secret files that lie on this laptop already stay on its disk. Even when you delete them, somebody who searches the whole disk can perhaps still find them.
- If you lose the five words, your files are gone. Whoever has the words has your files.
- Without internet there are no hidden files in that session. When it stays away at the end, you lose what came after the last save.
- Your router and your internet provider see the name `nails.run` at every session, also with Tor. Without Tor they see your storage company and which websites you open too. Tails always uses Tor, here you have to choose it each time. A VPN that is on every day hides all of that from them.
- The log of your normal system says that you became administrator shortly before you switched off, also when you only look around. Somebody who reads it can count such days.
- Whoever watches sees the laptop come back after "Power off", with a page that asks for five words.
- Three people of the project hold a key each. Two of them together can send a bad program to everybody, and nobody would see it.
- If a program on your normal system already spies on you, it reads along here too. Tails starts a Linux of its own and is better there.

## Before you begin

- Take an hour in which nobody comes in. If you stop the setup before "Done", you begin again with new words.
- Read this on your phone in a private window, because the laptop starts again after step 9 and its browser writes the name of this page to the disk. If you opened it there already, delete it from the history. A search of the whole disk can perhaps still find it.
- Write the three lines of step 7 on paper and also the three points of "Copy this part" from [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md). They are no secret, but the paper shows that you use this.
- If you have a VPN or proxy program, read [LAPTOP.md](LAPTOP.md) first. Many write `nails.run` into a log on your disk.
- A Wi-Fi that opens a web page first, like in a hotel, can work when you were online in it as you typed the lines. If not, take the internet of your phone. Have the password of your Wi-Fi ready, because on some laptops our page asks for it, for example with Fedora. One that wants a name too, like eduroam, works only when you were in it as you typed the lines, and not with Fedora.
- The first session can also be on the laptop of a friend with one of these Linuxes, because your words work on all of them. It is easier when your login name is the same there.
- You can look around before you decide anything. Do steps 1 to 12 and type `stop` in the setup. At "Power off" everything you did is forgotten.

## The first session

1. Save your open work, close big programs and plug in the charger.
2. Open the ordinary terminal of your desktop, the program for typed commands. Never take the one of VS Code, Warp or tmux, because they can write what you type to the disk.
3. Type `sudo -i` and press Enter.
4. Type your password and press Enter. Nothing or only stars show. If nothing asks for it, don't type it. If it says that you are not allowed, stop and ask the person who set up your laptop.
5. Type `sh` and press Enter. The line now begins or ends with `#`. If it ends with `$`, close the window and start again.
6. The first time, compare the three lines below with a second place, a friend who uses this or another website. A false page could show false lines.
7. Type these three lines, each with Enter. **Never copy them**, because the desktop can write that to the disk. Our screens call them the public lines.

   ```sh
   export HISTFILE=
   cd /run && curl -qsO https://nails.run/saltatopuserebbfucmprnat
   b2sum -l96 salt* | tr 0-9 l-u | xargs -L1 sh
   ```

   `l` is always the small letter L. The number 1 stands only in `-L1`. `-qsO` ends with the big letter O. The long name has no number and no blank in it. One wrong sign in the last line can start a false file, so compare each line before you press Enter. The first two show nothing. If a text appears there, don't do what it says.
8. Wait for "Ready". On a slow Wi-Fi that can take some minutes.
9. GNOME and KDE now ask if the laptop should switch off. Click yes, because Enter can mean no there. Without an answer it goes off within a minute. On any other desktop, or when no question comes, click "Power off" yourself within ten minutes. Later it only switches the laptop off, and "Restart" is an ordinary restart. When you read "Updates are waiting", say no to them there, or our page does not come.

   ![The question of GNOME. Cancel has the blue ring, so click Power Off](pictures/power-off.png)
10. A page asks for five words. Do you want Tor, so that your Wi-Fi and your storage company learn less about you? Then read [TOR.md](TOR.md) before you begin and click "Tor: no" here first. You have no words yet, so click "First time here?". When the page is only text, as always on Fedora, type `new` and press Enter.

    ![Our page with five boxes for the words, and below them the buttons for the net, for Tor and for the first time](pictures/words.png)
11. Log in as always. **When the laptop starts without our page, it is your normal system,** and everything you write there stays on the disk. Only the hidden session has the folder "Normal files" in your home.
12. The setup opens by itself and says what to do. When it does not open, open a terminal and type `sh /run/setup`.
13. Write the five words that it shows on paper, and below them the login name that stands there. On another laptop you need both. Whoever finds this paper can open your files. Destroy it when you know the words, and always before you cross a border. Then press Enter and type the words once.
14. The setup now wants a mailbox and an account for your storage, and it shows a password for that account. Mark it there, click it with the right button and choose Copy. Copying is fine here. Take a name for the mailbox that says nothing about you and a password of its own. Let the browser keep that password, it is saved with your files.
15. Paste the address of your storage and wait for "Done". Before that nothing is saved. The company can't read your files. Then work.
16. Click "Power off" and stay with the laptop until it is off. It shows "Saved" with a date. Remember the date. If it says that something is missing, read it and press Enter. When you switch the laptop on again your normal system starts.

    ![Our last page says "Saved" with a day and a time](pictures/saved.png)

## While you work

- **If somebody comes, hold the power button until the screen is dark.** A short press only asks if the laptop should switch off, and your files stay on the screen. You lose what came after the last save. Stay with the laptop for a minute, because its memory keeps things for some seconds. Closing the lid does not help: GNOME only locks the screen, and KDE only makes it dark until somebody opens the lid.
- Everything in your home is saved every five minutes, for example Documents and Desktop. What you change outside of your home is forgotten.
- A message comes when a save fails, and another one when all is saved again. Repair the Wi-Fi before you click "Power off". After that only a network cable helps.
- Never sign in to the sync of your browser, or to any account that you use in your normal system too. What you open here can go to its disk that way.
- You can read your normal files in the folder "Normal files" and you can't change them.
- Your programs start like new. [NEW-WORDS.md](NEW-WORDS.md) brings your old settings along. It also has a second storage place, and new words when somebody saw yours.

## Every other session

1. Do steps 1 to 9 again, without step 6. The lines are the same every time.
2. Type your five words. On the page the first letters of each are enough, on the text screen type them whole. If it says that the program is old, don't type them. Switch off and try another Wi-Fi, because somebody may keep a newer one from you.
3. The page shows when you last saved. When the date is right press Enter, log in and work. If you saved later than that, switch off and try another Wi-Fi. If you go on with old files, your next save takes the place of the newer ones.
4. Click "Power off" and stay until the laptop is off. If it says "Not saved yet" it tries again until it works. If you give up there twice, everything after your last save is gone.

## When a line goes wrong

Press Ctrl C, then Enter, and look that `#` stands there. Compare your paper sign by sign and type **all three lines** again. When `$` stands there or Ctrl C does not help, close the window and begin with step 2. Never press Ctrl \, because that can write the line to your disk. When a long name and "No such file" come, never type that name.

On NixOS, Arch Linux and Fedora you need not type them again, because the arrow key up brings them back. Press it until `export HISTFILE=` stands there, look at the line and press Enter. Do the same for the second line and for the third. Repair what is wrong before you press Enter. On Debian and Ubuntu the key only writes odd signs.

[WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md) says what each text means and what to do when it stays like this.
