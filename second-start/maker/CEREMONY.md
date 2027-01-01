# The makers' ceremony

For the three people who hold the keys, here A, B and C. Your keys and all files that you make lie in a folder of their own, here `~/keys`. They never lie in the source, because building copies the source to a place that everybody on the computer can read. Type all commands in `~/keys`, and first this one in every new terminal, with the path of your own copy of the source:

```sh
bash
M=~/source/second-start/maker
```

## What can go wrong for good

- What was signed once is good for ever. Never sign a trial with a real key.
- Two of the three **first keys** can start any program on every laptop, for ever, with any place that they can write to. Two of the three **daily keys** can do the same until you open the drawer. After that too, when somebody holds one old place and blocks the others.
- When two first keys are lost, nobody can repair two stolen daily keys any more. Then everybody needs new words.
- When the last file in between is lost, nobody can go on from there. Keep every finished `b`, `b2`, `b3` at three places.
- One maker alone can't start a false program, but can still hide something in the source. So the second one reads what changed and builds it too.

## What each of you has

- A computer that does nothing else. Best it never goes online after the setup, and files come and go on a stick.
- A second computer that builds the program, because building needs the internet. `result/program` comes over on the stick. `result/c` and `result/t` belong to it and go up with it.
- OpenSSH 10.6 or newer (`ssh -V`) and `python3`.
- Two sticks for the first key, and a place for each that burns down alone.
- A paper with the password of the first key, at a third place. You need it in ten years.
- A way to talk to the others where you know the voice. You compare long numbers there.

A version number is used once and only goes up. `DAY` is the same day for all three, in UTC.

## Day one

1. Each maker makes two keys, each with a password of six random words. When you press Enter twice, the key has no password and nothing tells you. A types this, B and C the same with their letter:

   ```sh
   ssh-keygen -t mldsa44-ed25519 -C "" -f first-A
   ssh-keygen -t mldsa44-ed25519 -C "" -f day-A
   ```

   Send only the two files with `.pub` at the end to the others. Read them the lines of `ssh-keygen -lf first-A.pub` and `ssh-keygen -lf day-A.pub` over the phone.
2. One of you puts the three first keys and the three real addresses into `first.sh` and takes out its last line, the one of the trial words. The same three places go into `addresses.sh`, with `c` at the end, and into the lines for GitHub and GitLab in `WHEN-NOTHING-COMES.md`. The two link services stand in `addresses.sh` too, and `maker/README.md` says how to put them up. Everybody reads the whole file and spells the three addresses aloud, because nobody can ever change them. Nothing may say WRONG:

   ```sh
   python3 $M/check-b.py $M/../first.sh
   ```

3. Everybody makes the first `b` on their own computer. It is a file in between, so all that comes later can be repaired without new words. The words at the end of `first.sh` are still missing. The same file comes out when they stand there:

   ```sh
   DAY=2027-01-31 sh $M/new-key.sh $M/../first.sh 1 first-A.pub day-A.pub first-B.pub day-B.pub first-C.pub day-C.pub > next
   ```

4. All three sign it with the first key. `sign.sh` shows 64 signs. Compare all of them with the others, then type `yes`:

   ```sh
   sh $M/sign.sh first-A next second-start > A.sig
   ```

5. Put it together twice, so that every one of the three keys has shown that it counts:

   ```sh
   cat A.sig B.sig next > b
   cat B.sig C.sig next > other
   python3 $M/check-b.py $M/../first.sh b
   python3 $M/check-b.py $M/../first.sh other
   ```

6. The program itself is `b2`. Set `VERSION=2` and the day in `version.sh`, and everybody builds it on the second computer with `nix-build $M/..`. All three sign with the daily key:

   ```sh
   sh $M/sign.sh day-A result/program second-start-2 > A.sig
   ```

   ```sh
   cat A.sig B.sig result/program > b2
   cat B.sig C.sig result/program > other
   python3 $M/check-b.py b b2
   python3 $M/check-b.py b other
   ```

7. **The last look before the search.** Put `c`, `t`, `b2` and `b` up at all three real places, one place whole and then the next. `c` is `result/c` and `t` is `result/t`. Then run `first.sh` without its words on a laptop, as root: `cp $M/../first.sh /run/f; cd /run; sh f`. It has to say "Ready". When it says "Only 2 of 3 places", one address is wrong. After the search nobody can repair that, so go back to step 2 and take the next number in step 3.
8. Each of the three makes the file from step 3 once more and compares it with the signed one. It has to say nothing:

   ```sh
   DAY=2027-01-31 sh $M/new-key.sh $M/../first.sh 1 first-A.pub day-A.pub first-B.pub day-B.pub first-C.pub day-C.pub | cmp - next
   ```

9. **The drawer.** Copy the first key, its `.pub` and its `.numbers` to two sticks. Then try each stick: copy the files from it into an empty folder, type `chmod 600 first-A` there and the line from "Once a year". Read the password from the paper. Only when both sticks and the paper are good, delete the first key on the computer. Put the sticks at two places, never where the key of another maker lies. They come out again only when two daily keys are lost or one is stolen.
10. Say in public at which two places new words would stand, and that nobody should take words that stand at one place only. You need that when two first keys are stolen.
11. Only now the search for the words begins, because every other letter in `first.sh` means other words. Put the file that the search found in the place of `first.sh`. `tail -n 1 $M/../first.sh` has to show a line that begins with `# drand`. Then all three do step 8 again, before anybody hears the words.
12. Put the words into the public lines in `README.md` and into the other second lines and the one for the stick in `WHEN-NOTHING-COMES.md`. The last public line gets only the first word, and so does the sentence `calm*` in `WHEN-NOTHING-COMES.md`. Look with `grep` that no old word is left. Put up the first file under its words at `nails.run`, at `start.nails.run`, at GitHub and at GitLab. None of them may send on to another address, because the public lines do not follow. Then type the public lines on a laptop of somebody else, once with `nails.run`, once with `start.nails.run` and once with each of the lines for GitHub and GitLab.

## After every upload

Type the public lines on a laptop. It has to show the new version and "Ready", and never "Only 2 of 3 places". `c` and `t` always come from the same build as the program. With another one everybody reads "The tools did not come whole", and none of your tools sees that before.

## Once a year

Take the stick that you did not take last year and look if the key and the password on the paper are still good. It has to say nothing, and it signs nothing:

```sh
ssh-keygen -y -f first-A | cut -d " " -f 1,2 | cmp - <(cut -d " " -f 1,2 first-A.pub)
```

## A new version

1. Count up `version.sh` and set the day. Two of you read what changed and build it.
2. Both sign and compare the 64 signs:

   ```sh
   nix-build $M/..
   sh $M/sign.sh day-A result/program second-start-2 > A.sig
   ```

   GitHub builds the same files twice for every commit. The page of the run `check` shows the hash of `program`, and it has to be these 64 signs. That is a third look and never takes the place of your own build, because GitHub can show what it wants.

3. Put it together and look at it, with the one that is up now behind it:

   ```sh
   cat A.sig B.sig result/program > new
   python3 $M/check-b.py b new b2
   ```

4. Rename `new` to `b2`. Put up `t`, `c` and right after it `b2` at one place, then at the next. GitHub and GitLab come last, because they give out old files for some minutes. `b` stays as it is.
5. Set `LEAST` in `watch.sh` to the new number, and add `b3` to its `FILES` when that is the program now. GitHub asks all public places three times a day with it (the run `watch`) and sends a mail when a place gives out something else. You can do it too: `sh $M/watch.sh`.

## One daily key is lost

Here C lost it. Do this the same day, because two have to be left. When you can't say for sure that nobody found it, treat it as stolen.

1. C makes a new key `day-C2` like on day one, and the others compare it on the phone.
2. A and B make the file in between, each on their own computer. It is made from the last one. That is `b` when nothing like this happened since day one:

   ```sh
   DAY=2027-06-01 sh $M/new-key.sh b 4 day-C.pub day-C2.pub > next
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

## New addresses

Do it while at least one of the old places still belongs to you. Name all places of the future, two or three, each at another company. Old ones can be among them.

1. Two of you make the file in between from the last one, sign it and look at it:

   ```sh
   DAY=2027-09-01 sh $M/new-key.sh b2 6 https://new.example/b https://new2.example/b > next
   sh $M/sign.sh day-A next second-start-3 > A.sig
   ```

   ```sh
   cat A.sig B.sig next > new
   python3 $M/check-b.py b2 new b3
   ```

2. `mv new b3`. Put all places into `addresses.sh` too, with `c` at the end. When `start.nails.run` is the place that goes, its link service goes too. Then put one up at the new place with a copy of the list, see `maker/README.md`, and change `LINKS` as well. From now on the program is `b4`, signed for `second-start-4`.
3. Put all files at the new places first: `t`, `c`, `b4`, `b3`, `b2`, `b`. Then put `b3` at every old place that still works, and leave it there for ever.

When all old places are gone at once, this file reaches nobody. Then people type `export P=ADDRESS` in every session.

## Two daily keys are lost, or one is stolen

1. All three make new daily keys. Never take an old one along, not even a good one.
2. Two of you open the drawer. The file is made from `first.sh` again, with the addresses of today:

   ```sh
   DAY=2027-10-01 sh $M/new-key.sh $M/../first.sh 8 https://new.example/b https://new2.example/b first-A.pub day-A3.pub first-B.pub day-B3.pub first-C.pub day-C3.pub > next
   sh $M/sign.sh first-A next second-start > A.sig
   ```

   ```sh
   cat A.sig B.sig next > new
   python3 $M/check-b.py $M/../first.sh new b
   ```

   Do the last line once more with `b2` and with `b3` in place of the last `b`. No stolen key may come along, also not one that came later.
3. `mv new b`. The program is `b2` again, signed for `second-start-2` with the new daily keys. The old `b2` and `b3` count nowhere behind the new `b`.
4. Put up `t`, `c`, `b2`, then `b`, at all places. An old `b` that stays somewhere still leads to the old keys, so look at every place yourself.
5. Copy the new `.numbers` to both sticks and close the drawer again.

## A first key is lost or stolen

- **Lost:** nothing changes for people. The two others can still open the drawer, but the third one can never be replaced in `first.sh`.
- **Stolen:** the thief needs a second one. Nobody can make that key worthless. The two others can destroy theirs with every copy, then nobody can open the drawer any more, neither the thief nor you.
- **Two of them stolen:** everybody needs new words. They stand at the two places that you named on day one.
