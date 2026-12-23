# README media

The images the README shows. Each one is made from the real code. None is a
mockup.

| File | What it is | Made by |
|---|---|---|
| `demo.gif` | Seven screenshots of one session in a NixOS test VM, shown in turn | the `media-readme-demo` VM test, then `ffmpeg` |
| `window.png` | Three pages of the window side by side | the window's golden-image test, then ImageMagick |

## `demo.gif`

The `media-readme-demo` VM test
(`nix/e2e-tests/tests/media/media-readme-demo.nix`) boots the graphical
test VM (lightdm, icewm, a terminal), types the README's commands into the
terminal and takes a screenshot at each step with QEMU's screen dump. The test
asserts each step, so a frame cannot show a step that did not happen: the
hidden root after `activate`, `place` hidden in `status`, the power-off after
`deactivate` and the plain decoy root after the next boot. The hidden volume is
set up off screen, and `activate` runs with `--overlay-only`, which leaves out
the hidden NixOS build to keep the run short.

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

`demo-out/` then holds `01-decoy-desktop.png` to `07-decoy-again.png`. Make the
animation, three seconds a frame, with one palette for all of them:

```bash
ffmpeg -framerate 1/3 -pattern_type glob -i 'demo-out/0*.png' \
  -vf "split[a][b];[a]palettegen=max_colors=128:stats_mode=full[p];[b][p]paletteuse=dither=none" \
  -loop 0 docs/media/demo.gif
```

The file in this folder was made with that command, at the VM's 1280 by 800,
from the `media-readme-demo` artifact of E2E run
[51411425942](https://github.com/WitteShadovv/nails/actions/runs/51411425942)
(dispatched with `media` on 2026-12-23; GitHub keeps the artifact 14 days).

## `window.png`

The window's golden-image test (`gui/nails-gui/tests/golden.rs`) draws its key
pages with Slint's software renderer from the real window code, fed with
output recorded from the real command line, and compares each with a PNG in
`gui/nails-gui/tests/golden/`. `window.png` puts three of those PNGs side by
side:

```bash
cd gui/nails-gui/tests/golden
magick 02-decoy-ready-narrow.png 13-activate-question-advisory.png 07-hidden.png \
  -bordercolor '#c8c8c8' -border 1 -bordercolor none -border 10 +append -strip \
  ../../../../docs/media/window.png
```

When the golden images change, make it again.
