# NAILS brand files

A small set of files for places outside the docs: a repository avatar, a
wordmark for talks or slides, and the image GitHub shows when someone shares a
link to the repository. The README banner and the docs logo stay in
[`docs/assets/`](../../assets/README.md).

## Files

| File | What it is | Use it for |
|---|---|---|
| `mark-tile.svg`, `mark-tile.png` | The mark on a dark teal square with round corners, 512 x 512. | Avatars and square icons. |
| `wordmark-light.svg` | The mark and the name in dark teal. | Light backgrounds. |
| `wordmark-dark.svg` | The mark and the name in light teal. | Dark backgrounds. |
| `social-preview.svg`, `social-preview.png` | 1280 x 640: the mark, the name, the README's one-line description and "Alpha security software · GPL-3.0-or-later · nails.run". | The repository's social preview. |

The mark is the drawing from [`docs/assets/logo.svg`](../../assets/logo.svg): a
nail through a snowflake whose lower part fades out. These files only give it
fixed colours, so it looks the same on any background. The PNGs are rendered
from the SVGs; edit the SVG and render again.

## Colours

| Colour | Hex | Where it comes from |
|---|---|---|
| Dark teal | `#0b4f4a` | The session marker colour, `TEAL` in `nails-kexec/src/marker.rs`, and the default `teal` of `desktop.colour` in `nails-kexec/src/hidden-module.nix`. |
| Light teal | `#d6ebe8`, `#eef6f5` | Text and the top of the mark on dark teal. |
| Mid teal | `#5f948e` | The faded end of the mark and the rule under the name. |

The brand uses the marker's colour but not its diagonal stripes. In the
[kexec preview](../../kexec-preview.md), which is unreleased, the striped image
is what a hidden session with GNOME or KDE Plasma shows on its desktop, lock
screen and login screen (`nails-kexec/src/marker.rs`). Keeping the stripes out
of the brand keeps that picture tied to the session only. The hidden NixOS
volume system lets you pick another marker colour with `desktop.colour`; a clone
of the decoy (`nails-kexec init --clone`) always uses teal.

## Text in the images

The SVGs set their text in the viewer's system sans-serif font, so the
wordmarks can look slightly different from one system to the next. The PNGs
were rendered with DejaVu Sans. Keep any text you add true: the preview repeats
the README banner's line and the alpha status the README states. If the project
leaves alpha or changes its licence, change the preview with it.

## Rendering the PNGs

The PNGs were made with `rsvg-convert` from librsvg and shrunk with `optipng`:

```bash
rsvg-convert -w 1280 -h 640 docs/media/brand/social-preview.svg -o docs/media/brand/social-preview.png
rsvg-convert docs/media/brand/mark-tile.svg -o docs/media/brand/mark-tile.png
optipng -o5 docs/media/brand/*.png
```

Point fontconfig at DejaVu Sans (for example with a `FONTCONFIG_FILE` that
lists only that font) to get the same letters as the committed PNG.

## Setting the social preview

GitHub has no file in the repository for this. A maintainer uploads
`social-preview.png` by hand under the repository's Settings, General, Social
preview. GitHub's
[guide](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/customizing-your-repositorys-social-media-preview)
recommends 1280 x 640 pixels.

## Licence

Like the rest of the tree, these files are under GPL-3.0-or-later (see
`REUSE.toml`).
