# The window: a program that draws one page, and window.sh, which puts it over our text screen. To take
# it out delete this folder and what names it: "window" in ../default.nix, the last line of
# ../second/common.sh and Inter in NOTICE. Then all is text. In ../tests only what says "window" goes too.
{ pkgs, static }:
let
  # All letters of the window, drawn here so that no program of ours ever reads a font: the number
  # of a letter, then thin and bold how wide it is and its outline, each piece a curve of three points
  letters = pkgs.runCommand "second-start-letters.rs" { } ''
    ${pkgs.python3.withPackages (p: [ p.fonttools ])}/bin/python3 -I - > $out << END
    from fontTools.pens.basePen import BasePen
    from fontTools.ttLib import TTCollection
    class Outline(BasePen):
        def _moveTo(self, to): self.first = to
        def _lineTo(self, to): self._qCurveToOne(to, to)
        def _closePath(self): self._lineTo(self.first)
        def _qCurveToOne(self, by, to):
            self.all.append([round(v) for v in (*self._getCurrentPoint(), *by, *to)])
    def letter(font, name):
        pen = Outline(font.getGlyphSet()); pen.all = []; font.getGlyphSet()[name].draw(pen)
        assert all(-1024 < y < 3072 for piece in pen.all for y in piece[1::2]), name
        return f"({font['hmtx'][name][0]}., &{pen.all})"
    fonts = TTCollection("${pkgs.inter}/share/fonts/truetype/Inter.ttc").fonts
    names = {n: m for n, m in fonts[0].getBestCmap().items() if 31 < n < 0x250 or 0x370 <= n < 0x483 or 0x489 < n < 0x530 or 0x1e80 <= n < 0x1f00 or 0x2010 <= n < 0x20c0 or n == 0x2713}
    print("static LETTERS: &[(u32, [(f32, &[[i16; 6]]); 2])] = &[")
    for number, name in [(0, fonts[0].getBestCmap()[0x25a1]), *sorted(names.items())]:
        print(f"({number}, [{letter(fonts[0], name)}, {letter(fonts[12], name)}]),")
    print("];")
    END
  '';
in
static.runCommandCC "second-start-window"
  {
    nativeBuildInputs = [ static.buildPackages.rustc ];
    LETTERS = letters;
    WORDS = ../second/words.txt;
  }
  ''
    mkdir $out; cp ${./window.sh} $out/window.sh; cp ${./window.rs} window.rs
    rustc --edition 2024 --target x86_64-unknown-linux-musl -C linker=$CC -C opt-level=3 -C lto \
      -C panic=abort -C strip=symbols --out-dir $out window.rs
  ''
