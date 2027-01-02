# All orders for work on NAILS. "just" alone shows them. The tools come with "nix develop".

# with NEWEST=1 the tests run on the newest NixOS of today, see second-start/tests/newest.nix
newest := if env("NEWEST", "") == "" { "" } else { "--arg linux 'import second-start/tests/newest.nix'" }

_:
    @just --list --unsorted

# format and lint, some seconds. Before every commit
check: size name
    nixfmt --check $(git ls-files '*.nix')
    ruff format --check
    ruff check
    rustfmt --check --edition 2024 $(git ls-files '*.rs')
    @# the letters of the window are made when it is built, here it has none
    d=$(mktemp -d); echo 'static LETTERS: &[(u32, [(f32, &[[i16; 6]]); 2])] = &[];' > $d/letters.rs; \
      for f in $(git ls-files '*.rs'); do LETTERS=$d/letters.rs WORDS=$PWD/second-start/second/words.txt \
        clippy-driver --edition 2024 --emit metadata --out-dir $d -D warnings -A clippy::type_complexity \
        -A clippy::precedence -A clippy::chunks_exact_to_as_chunks $f || exit; done; rm -r $d
    gofmt -d $(git ls-files '*.go') | diff /dev/null -
    php -l second-start/links/index.php > /dev/null
    shellcheck $(git ls-files '*.sh')
    actionlint
    zizmor --offline --quiet .github
    reuse lint --lines
    gitleaks dir --verbose --redact --no-banner --log-level error .

# writes all files in the right form
fix:
    nixfmt $(git ls-files '*.nix')
    ruff check --fix --exit-zero
    ruff format
    rustfmt --edition 2024 $(git ls-files '*.rs')
    gofmt -w $(git ls-files '*.go')

# how long the program is without comments, empty lines, tests and the tools of the makers
size:
    @lines=$(cat $(git ls-files second-start | grep -vE '/(.*\.md|.*\.png|maker/.*|tests/.*|window/(screen|test|tests)\..*|words\.txt.*|\.shellcheckrc)$') | \
      grep -cvE '^\s*(#|//|$)'); most=$(grep -o 'at most [0-9,]* lines' CONTRIBUTING.md | tr -dc 0-9); \
      echo "The program has $lines lines, $most is the most."; [ $lines -le $most ]

# the first file never changes without other words, and these stand in the guide
name:
    @name=$(b2sum -l96 < second-start/first.sh | head -c24 | tr 0-9 l-u); echo "The first file has the name $name."; \
      grep -q "https://nails.run/$name\$" second-start/README.md || { echo 'The guide has another name.'; exit 1; }

# the files for the net in result/, and their hashes
build:
    nix-build second-start
    cd result && sha256sum a c t line program

# one test: links maker lock empty window shells sessions stories.zsh .fish .change .nothing .gone .vpn .tor
test what:
    nix-build second-start -A {{ what }} -o result-{{ what }} --keep-going {{ newest }}
    [ ! -d result-{{ what }}/bin ] || result-{{ what }}/bin/*

# They begin with the last one. The long ones stand there, and one that begins last would run alone at the end
# the small tests as root, four beside each other. "just small 1/2" is half of them
small part="1/1":
    nix-build second-start -A small -o result-small {{ newest }}
    sed -n 's/^def test_\(\w*\).*/\1/p' second-start/tests/small.py | tac | awk -v p={{ part }} \
      '{split(p, x, "/")} NR % x[2] == x[1] % x[2]' | sudo xargs -P 4 -n 1 result-small/bin/second-start-small

# chosen small tests many times, each time with other moments: "just again 20 pulled_plug ctrl_c"
again times +names:
    nix-build second-start -A small -o result-small {{ newest }}
    seq {{ times }} | sudo xargs -P 4 -I N result-small/bin/second-start-small N {{ names }}

# both sessions on a laptop with another Linux, as root: "just laptop arch". The names: tests/image.sh
# "just laptop arch tor" is the story with Tor there, and with "vpn" the one with a VPN. "just laptop
# arch-kde desktop" goes by the screen and the mouse, also on ubuntu-gnome, fedora-gnome and debian-gnome
laptop name story="sessions":
    nix-build second-start -A laptop.{{ story }} -o result-laptop
    sudo result-laptop/bin/second-start-laptop {{ name }}

# only the public lines on another Linux, as root: "just linux docker.io/library/archlinux"
linux image:
    sudo env "PATH=$PATH" sh second-start/tests/linuxes.sh {{ image }}

# do all public places still give out the right files? It asks the real ones
watch:
    sh second-start/maker/watch.sh
