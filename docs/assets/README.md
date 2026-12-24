# Documentation assets

Images used by the README and the docs. Every file here is plain text (SVG or a
text capture) except `logo.png`, so changes show up in a diff.

## Logo and banner

| File | What it is |
|---|---|
| `logo.svg` | The NAILS mark: a nail through a snowflake, its lower part fading out. Follows the viewer's colour scheme. |
| `banner-light.svg`, `banner-dark.svg` | The README banner, for light and dark backgrounds. The README picks one with `<picture>` and `prefers-color-scheme`. |
| `logo.png` | The earlier raster version of the mark. The docs no longer use it. |

The SVGs are hand-written; edit them directly. A square tile for avatars, wordmarks
and the social preview image are in [`docs/media/brand/`](../media/brand/README.md).

## Terminal screenshots

`screenshots/` holds terminal "screenshots" as SVG. Each `NAME.svg` is rendered
from `NAME.txt`, a capture of real NAILS output with a short header that says
which command produced it and where.
The renderer wraps long lines and colours the status markers; it changes nothing
else.

| Screenshot | Source |
|---|---|
| `help.svg` | `nails -h` from a local build |

The body of `help.txt` is checked against the code by
`cargo test -p nails-cli --test cli_reference`. To refresh it, run that test
with `REGENERATE_CLI_DOCS=1`, then render:

```bash
scripts/render-terminal-svg.py --all docs/assets/screenshots          # rewrite every SVG
scripts/render-terminal-svg.py --all docs/assets/screenshots --check  # fail if one is stale
```

The screenshots of `check`, `activate` and `status` showed the engine of
releases before 0.4.0 and were removed. New ones should come from a VM test of
the entry.
