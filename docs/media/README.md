# README media

The images the README shows, and how they are made. Both come from one run of
an automated VM test. Captions and one box are added on top, as the table
says.

> **They show the soft-reboot engine, which is gone.** The
> `media-readme-demo` test was deleted with the soft-reboot engine and the
> rest of `nix/e2e-tests`. The sections below stay as the record of how these
> files were made, until a kexec cell makes new ones for design A.

| File | What it is | Made by |
|---|---|---|
| `demo.gif` | Five screenshots of one session in a NixOS test VM, cropped to the terminal, each with a caption added | the `media-readme-demo` VM test, then `ffmpeg` |
| `window.png` | The window's Hidden Session page, cut unchanged from one of the same screenshots | the `media-readme-demo` VM test, then `ffmpeg` |

## The test

The `media-readme-demo` VM test
(`nix/e2e-tests/tests/media/media-readme-demo.nix`) boots the graphical
test VM (lightdm, icewm, a terminal; the VM logs in by itself), sets up the
hidden volume and runs `nails init` off screen, then types
`nails check --overlay-only`, `nails activate -y --overlay-only`,
`nails status` and `nails deactivate -y` into the terminal and takes a
screenshot at each step with QEMU's screen dump. In the hidden session the
test also starts the window (`nails gui`, built with the `gui` cargo feature,
which no release enables) and moves it beside the terminal. `-y` skips the
question before the step, and `--overlay-only` leaves out the hidden NixOS
build to keep the run short. The test asserts each step, so a screenshot
cannot show a step that did not happen: the hidden root after `activate`,
`place` hidden in `status`, the power-off after `deactivate` and the plain
decoy root after the next boot.

It is a media test: it runs on demand only, never in CI's groups. On GitHub,
dispatch the E2E workflow with the `media` input; its Media job runs the test
alone and uploads the screenshots as the `media-readme-demo` artifact. Locally,
with KVM (under QEMU's emulation the graphical VM is so slow that `systemctl
show` of every loaded unit overruns the 30 seconds the `switch-units` check
gives it, and activation refuses):

```bash
nix build -L .#legacyPackages.x86_64-linux.e2e.media-readme-demo.driver -o demo-driver
mkdir demo-out
./demo-driver/bin/nixos-test-driver --output_directory "$PWD/demo-out"
```

`demo-out/` then holds `01-decoy-desktop.png` to `07-decoy-again.png`, at the
VM's 1280 by 800.

## `demo.gif`

Frames 02, 03, 04, 06 and 07, cropped to the terminal (850 by 656), with a
caption bar added below each and, on frame 07, a box that says the machine was
powered off and started again. Frames 01 (an empty terminal) and 05 (the
window, shown on its own as `window.png`) are left out. Four seconds a frame,
one palette for all, with `ffmpeg` and the DejaVu fonts of nixpkgs:

```bash
font=$(nix build --no-link --print-out-paths nixpkgs#dejavu_fonts)/share/fonts/truetype/DejaVuSans-Bold.ttf
mkdir cap
caption() { # n frame caption [box]
  printf '%s' "$3" >"cap/t$1.txt"
  vf="crop=850:656:0:0,pad=850:720:0:0:color=0x1f2430,drawtext=fontfile=$font:textfile=cap/t$1.txt:fontsize=24:fontcolor=white:x=18:y=656+(64-th)/2"
  if [ -n "${4:-}" ]; then
    printf '%s' "$4" >"cap/b$1.txt"
    vf="$vf,drawbox=x=60:y=230:w=730:h=180:color=0x1f2430@0.92:t=fill,drawtext=fontfile=$font:textfile=cap/b$1.txt:fontsize=26:fontcolor=white:line_spacing=14:x=(w-tw)/2:y=320-th/2"
  fi
  ffmpeg -loglevel error -y -i "demo-out/$2" -vf "$vf" "cap/$1.png"
}
caption 1 02-decoy-check.png '1/5  On the decoy: nails check says Ready to activate'
caption 2 03-decoy-activate.png '2/5  nails activate: soft-reboot into the hidden session'
caption 3 04-hidden-status.png '3/5  After the soft-reboot: nails status says ACTIVE'
caption 4 06-hidden-deactivate.png '4/5  nails deactivate: the machine powers off'
caption 5 07-decoy-again.png '5/5  The next power-on: the plain decoy' 'Powered off, then started again.
The plain decoy, no hidden session.'
ffmpeg -loglevel error -y -framerate 1/4 -i cap/%d.png \
  -vf "split[a][b];[a]palettegen=max_colors=96:stats_mode=full[p];[b][p]paletteuse=dither=none" \
  -loop 0 docs/media/demo.gif
```

## `window.png`

Frame 05, cut to the window and otherwise unchanged:

```bash
ffmpeg -loglevel error -y -i demo-out/05-hidden-window.png -vf crop=521:608:759:60 docs/media/window.png
```

The window's status line ("less than 1 min") and its rows are what the window
showed in that hidden session.

## Provenance

Both files were made on 2026-12-23 from the `media-readme-demo` artifact of
E2E run [51411425942](https://github.com/WitteShadovv/nails/actions/runs/51411425942),
a dispatch with `media` on the branch `docs/readme-refresh`. GitHub keeps the
artifact until 2027-01-06 and the run's commit may not stay reachable, so the
SHA-256 of each screenshot is kept here; anyone with the screenshots can make
the files again with the commands above and compare:

```text
fa60bbcfa891bc7c087dbe1927edf3ec9d855a0fb4ac60d268cbd9541b4d911f  01-decoy-desktop.png
0201fca07850a9c11f2e95f58e0f8d508ab820e37c3ba5508a7af92746bbbe74  02-decoy-check.png
69922fe7f20b049baf556ff4b2afcef3fa0d431b884dd1f7c685e8ad1da44531  03-decoy-activate.png
2999ed293d9c501b149cfd546f37baaa1622463887e734b1ca3d2cfb3dbd815b  04-hidden-status.png
620d505f04b22f3e64fb7fb5a63c33c430596c930aed4683625c523b12deb4e0  05-hidden-window.png
d730bfab38cc8d74a3d3c4e2dea7bf69f9909c873701896d80a7a2d11fc6add0  06-hidden-deactivate.png
b374aed44126298df4c85146acca4a7cb80c2d4c14827ff5bbed36434cf9c3c9  07-decoy-again.png
```

When the test changes what the screens show, make both again.
