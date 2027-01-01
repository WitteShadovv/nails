# New words, or another storage place

Do this when somebody saw your words or when you want another company. It takes two sessions. New words always need a new storage place.

1. In the first session type `sh /run/setup change`. Type the words of now, write the new ones on paper and make a new repository when it asks for one. When it says "Done" write "old" on the old paper and keep both.
2. Open the next session with the new words. When your files are there type `sh /run/setup empty` and then the old words. The program deletes everything that they open, and nothing brings it back. So when nobody saw your old words, work with the new ones for some days first. If it stops in the middle type it again. When somebody saved with the old words after the change, or when your newest save did not open in the session of step 1, it says that files did not come along and leaves that place alone. Open it with the old words, take what you need and delete the repository at the company yourself.
3. Do the three things on the last screen. Change your password at the company, because it came from the old words too. If your second place is a cloud, change its password too, then type `sh /run/setup second` and give it the new one. Then delete the empty repository there, and at a cloud empty its bin. Then tear up the old paper.

Until the first session says "Done" the old words are good. After it both are, and the old ones open the old files. What you lose with it:

- Only the newest save comes along, not the older ones.
- Until the second step whoever has the old words still opens the old files. Until you changed the password they can perhaps log in at the company and delete the new ones.
- Whoever copied the old place before can still open that copy with the old words.
- For some days your files lie at the company twice, so they need twice the room.
- When both of our websites lose the new link after the second step, you have to type the address of your storage place yourself, see [WHEN-NOTHING-COMES.md](WHEN-NOTHING-COMES.md).

## A second storage place

A company can close your account or lose your files. So put them at a second company too, after the setup or in any later session. Open a terminal and type `sh /run/setup second`. Your words stay the same.

It takes an ordinary cloud with WebDAV, like Koofr, mailbox.org or a Nextcloud, or another place with restic over https. Type the address that the cloud shows for WebDAV, then your name and your password there. Many clouds want a password only for programs, you make it in their settings. **We have tried none of these companies yet**, only servers of the same kind on our own computers (rclone, Apache, Nextcloud). Take a new account for it, because whoever has your five words gets into all of that cloud. Never sync that account on this laptop, else its app writes our folder to your disk. A cloud can only be the second place. So when one goes wrong you still have all files at the first company.

When one of your two companies is gone, the same line puts another one in its place. The place that your files came from in this session stays. When it is that one, save, and type the line in the next session. Your words still open what lies at the other one, so delete it there yourself. If the last page says that it gave no files at your login, look first if you miss something.

With two storage places, when one of them does not answer at the start, you say yourself if the date of the last save is right.

## Your old settings

In the first session the desktop is plain dark green with GNOME, KDE Plasma, Xfce, MATE and LXQt. What you change there later stays.

The hidden home begins empty, so your programs start like new. These lines bring the settings of your normal desktop and shell along, once. What you change later in the normal system does not follow. Everything in these settings comes along, also a password that you wrote there.

```sh
# GNOME
XDG_CONFIG_HOME="$HOME/Normal files/.config" dconf dump /org/gnome/desktop/ | dconf load -f /org/gnome/desktop/
# fish
cp -rL ~/"Normal files"/.config/fish ~/.config/
# sway, and the same with hypr or i3 in its place
cp -rL ~/"Normal files"/.config/sway ~/.config/
```

Never bring all settings of GNOME (`dconf dump /`), and copy no settings of a program that saves or sends by itself, like a backup or a sync of files. It would begin in the hidden desktop too and take your hidden files.

The line for GNOME also brings your normal background. Choose another one, so that you always know where you are.
