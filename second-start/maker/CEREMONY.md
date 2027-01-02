# The makers' ceremony

For the three people who hold the keys, here A, B and C. Your keys and all files that you make lie in a folder of their own, here `~/keys`. They never lie in the source, because building copies the source to a place that everybody on the computer can read. Type these lines first in every new terminal, with the path of your own copy of the source:

```sh
bash
mkdir -p ~/keys; cd ~/keys; M=~/source/second-start/maker
```

Where a command names only A, B and C type their own letter there. The days and the numbers in the commands are examples:

- `DAY` is the day of today in UTC, and all three type the same one.
- A number is used once and only goes up. The programs (`version.sh`) and the files in between (`new-key.sh`) share one row of numbers.

## What can go wrong for good

- What was signed once is good for ever. Never sign a trial with a real key.
- Two of the three **first keys** can start any program on every laptop, for ever, with any place that they can write to. Two of the three **daily keys** can do the same until you open the drawer. After that too, when somebody holds one old place and blocks the others.
- When two first keys are lost, nobody can repair two stolen daily keys any more. Then everybody needs new words.
- When the last file in between is lost, nobody can go on from there. Keep every finished `b`, `b2`, `b3` at three places.
- One maker alone can't start a false program, but can still hide something in the source. So the second one reads what changed and builds it too.

## What each of you has

- A computer that does nothing else. Best it never goes online after the setup, and files come and go on a stick.
- A second computer with [Nix](https://nixos.org/download/) that builds the program, because building needs the internet. It has the same source. Type `nix-build $M/..` there and bring `result/program` to the first computer on a stick, into the folder `~/keys/result`. Make that folder there once. `result/c` and `result/t` go up with the program.
- OpenSSH 10.6 or newer (`ssh -V`) and `python3`.
- Two sticks for the first key, and a place for each that burns down alone.
- A paper with the password of the first key, at a third place. You need it in ten years.
- A way to talk to the others where you know the voice. You compare long numbers there.

## Day one

1. Each maker makes two keys, each with a password of six random words. When you press Enter twice, the key has no password and only `sign.sh` tells you.

   ```sh
   ssh-keygen -t mldsa44-ed25519 -C "" -f first-A
   ssh-keygen -t mldsa44-ed25519 -C "" -f day-A
   ```

   Send only the two files with `.pub` at the end to the others. Read them the lines of `ssh-keygen -lf first-A.pub` and `ssh-keygen -lf day-A.pub` over the phone.
2. **One of you** puts the three first keys into `first.sh` and takes out its last line, the one of the trial words. Don't do that by hand, because one blank too much spoils a key:

   ```sh
   for k in A B C; do
     sed -i "s| ${k,} 'ssh[^']*| ${k,} '$(cut -d ' ' -f 1,2 first-$k.pub)|" $M/../first.sh
   done
   sed -i '${/^# /d}' $M/../first.sh
   ```

   The three real addresses stand in there already. The same places stand in `addresses.sh`, with `c` at the end, and in the lines for GitHub and GitLab in `WHEN-NOTHING-COMES.md`. The two link services stand in `addresses.sh` too, and `maker/README.md` says how to put them up. Then count up `version.sh` and set the day. Don't begin again at 1, or everybody who saved with a trial version reads that the program is older than last time.
3. The others get this source for both of their computers. Everybody reads the whole `first.sh` and spells the three addresses aloud, because nobody can ever change them. Nothing may say WRONG. Compare the 64 signs of the last line. The copy stays in `~/keys`, you need it in step 11:

   ```sh
   python3 $M/check-b.py $M/../first.sh
   cp $M/../first.sh first.sh
   sha256sum first.sh
   ```

4. Everybody makes the first `b` on their own computer. It is a file in between, so all that comes later can be repaired without new words:

   ```sh
   DAY=2027-01-31 sh $M/new-key.sh first.sh 1 first-A.pub day-A.pub first-B.pub day-B.pub first-C.pub day-C.pub > next
   ```

5. All three sign it with the first key. `sign.sh` shows 64 signs. Compare all of them with the others, then type `yes`. Send your `.sig` to the two others:

   ```sh
   sh $M/sign.sh first-A next second-start > A.sig
   ```

6. Put it together twice, so that every one of the three keys has shown that it counts:

   ```sh
   cat A.sig B.sig next > b
   cat B.sig C.sig next > other
   python3 $M/check-b.py first.sh b
   python3 $M/check-b.py first.sh other
   ```

7. The program itself is `b2`. Everybody builds it on the second computer and brings `result/program` over. All three sign with the daily key and send the new `.sig` to the others:

   ```sh
   sh $M/sign.sh day-A result/program second-start-2 > A.sig
   ```

   ```sh
   cat A.sig B.sig result/program > b2
   cat B.sig C.sig result/program > other
   python3 $M/check-b.py b b2
   python3 $M/check-b.py b other
   ```

8. **The last look before the search.** Put `c`, `t`, `b2` and `b` up at all three real places, one place whole and then the next. Bring `first.sh` from `~/keys` on a stick to a laptop, type `sudo -i` there and then `cp /run/media/NAME/STICK/first.sh /run/f; cd /run; sh f`. It has to say "Ready". When it says "Only 2 of 3 places", wait ten minutes and try again, because GitHub and GitLab give out old files for some time. When it still says so, a file is missing or one address is wrong. After the search nobody can repair an address, so go back to step 2 then and take the next numbers.
9. **The drawer.** Copy the first key, its `.pub` and its `.numbers` to two sticks. Then try each stick like in "Once a year" and read the password from the paper. Only when both sticks and the paper are good, delete the first key on the computer. Put the sticks at two places, never where the key of another maker lies. They come out again only when two daily keys are lost or one is stolen.
10. **The search for the words.** Only now, because every other letter in `first.sh` means other words. One of you does it on the second computer. The first line has to show the 64 signs of step 3:

    ```sh
    sha256sum $M/../first.sh
    mkdir ~/search; cd ~/search
    cp $M/../first.sh $M/public-words.txt $M/check.py .
    python3 check.py promise first.sh public-words.txt
    ```

    Put these three files and `job.txt` where everybody sees the date. Do the rest a day later:

    ```sh
    cd ~/search; python3 check.py random
    F=$(nix-build $M --no-out-link); cp $F/{search,search.exe,card.cl,go.sh,go.bat} .
    ```

    Take the whole folder to a computer with a fast graphics card and type `sh go.sh` in it. On Windows click `go.bat`. Each hit becomes a file with the words as its name. `maker/README.md` says how to choose one.
11. Everybody looks at the chosen file with `python3 check.py check FILE`, in a copy of that folder on the second computer. Then put it in the place of `first.sh` in every copy of the source. Before the words go out, each of you types this on the first computer. The first line has to show one that begins with `# drand`, and the second one has to say nothing:

    ```sh
    tail -n 1 $M/../first.sh
    head -n -1 $M/../first.sh | cmp - first.sh
    ```

12. **The program once more,** because it holds the name of the first file, and that is another one now. Do all steps of "A new version". After the building `result/a` is the first file and `result/line` has the three public lines.
13. Put these lines into `README.md` and the long name into all lines of `WHEN-NOTHING-COMES.md`. The sentence `cocoa*` there gets the new first word. Write there too at which two places new words and new addresses would stand, and that nobody should take words that stand at one place only. You need that when two first keys are stolen. Take out what says that this is a test version. This line shows what is left, with the first two of the old words in it. At the end it has to show nothing:

    ```sh
    grep -nE 'cocoa|pasture|test version|for tests|real version' $M/../*.md $M/README.md $M/../../README.md $M/../tests/small.py
    ```

14. Put up the first file under its long name at `nails.run`, at `start.nails.run`, at GitHub and at GitLab. None of them may send on to another address, because the public lines do not follow. The source goes to GitHub too. Then type the public lines on a laptop of somebody else, once with `nails.run`, once with `start.nails.run` and once with each of the lines for GitHub and GitLab. At the end `sh $M/watch.sh` has to say "All right" on a computer with internet.

## After every upload

Type the public lines on a laptop. It has to show the new version and "Ready", and never "Only 2 of 3 places". `c` and `t` always come from the same build as the program. With another one everybody reads "The tools did not come whole", and only `watch.sh` sees that.

Set `LEAST` in `watch.sh` to the new number. `FILES` names what lies there now, the program last. GitHub asks all public places three times a day with it (the run `watch`) and sends a mail when a place gives out something else. You can do it too: `sh $M/watch.sh`.

Give the finished files and the new source to all three, also to the one who was away. A file in between that is made from an old one counts nowhere.

## Once a year

Take the stick that you did not take last year and look if the key and the password on the paper are still good. Copy the files from it into an empty folder and type `chmod 600 first-A` there. Then this has to say nothing, and it signs nothing:

```sh
ssh-keygen -y -f first-A | cut -d " " -f 1,2 | cmp - <(cut -d " " -f 1,2 first-A.pub)
```

## A new version

Two of you are enough. `b2` and `second-start-2` are the names of day one. After "One daily key is lost" and "New addresses" all of them are one higher.

1. Count up `version.sh` and set the day. Both read what changed, build it on the second computer and bring `result/program` over.
2. Both sign and compare the 64 signs:

   ```sh
   sh $M/sign.sh day-A result/program second-start-2 > A.sig
   ```

   GitHub builds the same files twice for every commit. The page of the run `check` shows the hash of `program`, and it has to be these 64 signs. That is a third look and never takes the place of your own build, because GitHub can show what it wants.

3. Put it together and look at it, with the one that is up now behind it:

   ```sh
   cat A.sig B.sig result/program > new
   python3 $M/check-b.py b new b2
   ```

4. Rename `new` to `b2`. Put up `t`, `c` and right after it `b2` at one place, then at the next. GitHub and GitLab come last, because they give out old files for some minutes. `b` stays as it is.

## One daily key is lost

Here C lost it. The two others do this the same day, because two have to be left. When you can't say for sure that nobody found it, treat it as stolen.

1. C makes a new key `day-C2` like on day one, and the others compare it on the phone.
2. A and B make the file in between, each on their own computer. It is made from the last one. That is `b` when nothing like this happened since day one:

   ```sh
   DAY=2027-06-01 sh $M/new-key.sh b 21 day-C.pub day-C2.pub > next
   sh $M/sign.sh day-A next second-start-2 > A.sig
   ```

   ```sh
   cat A.sig B.sig next > new
   python3 $M/check-b.py b new b2
   ```

3. This is the last `b2` and stays from now on. Every new version is `b3`, signed for `second-start-3`. Make the first one at once. Count up `version.sh` and build. C signs with the new key:

   ```sh
   mv new b2
   sh $M/sign.sh day-A result/program second-start-3 > A.sig
   ```

   ```sh
   cat A.sig C.sig result/program > b3
   python3 $M/check-b.py b2 b3
   ```

4. Put up `t`, `c`, `b3`, then `b2`, one place whole and then the next.

The next change of this kind is made from `b2` and becomes the last `b3`, the programs are `b4`, and so on. `new-key.sh` says each time how the files are called.

## New addresses, or a place has gone

Do it while at least one of the old places still belongs to you. Name all places of the future, two or three, each at another company. Old ones can be among them.

1. Two of you make the file in between from the last one, sign it and look at it:

   ```sh
   DAY=2027-09-01 sh $M/new-key.sh b2 23 https://new.example/b https://new2.example/b > next
   sh $M/sign.sh day-A next second-start-3 > A.sig
   ```

   ```sh
   cat A.sig B.sig next > new
   python3 $M/check-b.py b2 new b3
   ```

2. `mv new b3`. Put all places into `addresses.sh` too, with `c` at the end. When `start.nails.run` is the place that goes, its link service goes too. Then put one up at the new place with a copy of the list, see `maker/README.md`, and change `LINKS` as well. From now on the program is `b4`, signed for `second-start-4`. Count up `version.sh` and make the first one at once.
3. Put all files at the new places first: `t`, `c`, `b4`, `b3`, `b2`, `b`. Then put `b3` at every old place that still works, and leave it there for ever. `watch.sh` looks at the places in `addresses.sh` only, so look at the old ones yourself.
4. When `start.nails.run`, GitHub or GitLab has gone, put the first file at the new place too and change the lines in `WHEN-NOTHING-COMES.md`.

When all old places are gone at once, this file reaches nobody. Then people type `export P=ADDRESS` in every session.

## Two daily keys are lost, or one is stolen

1. All three make new daily keys. Never take an old one along, not even a good one.
2. Two of you open the drawer. Copy the first key, its `.pub` and its `.numbers` from the stick to `~/keys` and type `chmod 600 first-A`. The file is made from `first.sh` again, with the addresses of today:

   ```sh
   DAY=2027-10-01 sh $M/new-key.sh $M/../first.sh 25 https://new.example/b https://new2.example/b first-A.pub day-A3.pub first-B.pub day-B3.pub first-C.pub day-C3.pub > next
   sh $M/sign.sh first-A next second-start > A.sig
   ```

   ```sh
   cat A.sig B.sig next > new
   python3 $M/check-b.py $M/../first.sh new b
   ```

   Do the last line once more with `b2` and with `b3` in place of the last `b`. No stolen key may come along, also not one that came later.
3. `mv new b`. The program is `b2` again, signed for `second-start-2` with the new daily keys. Count up `version.sh` and make it at once like on day one. The old `b2` and `b3` count nowhere behind the new `b`.
4. Put up `t`, `c`, `b2`, then `b`, one place whole and then the next. `b` has to lie at the three places of `first.sh` too, because it asks no others. An old `b` that stays somewhere still leads to the old keys, so look at every place yourself.
5. Copy the new `.numbers` to both sticks, delete the first key on the computer and close the drawer again.

## A first key is lost or stolen

- **Lost:** nothing changes for people. The two others can still open the drawer, but the third one can never be replaced in `first.sh`.
- **Stolen:** the thief needs a second one. Nobody can make that key worthless. The two others can destroy theirs with every copy, then nobody can open the drawer any more, neither the thief nor you.
- **Two of them stolen:** everybody needs new words. They stand at the two places that you named on day one.
