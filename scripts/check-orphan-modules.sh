#!/usr/bin/env bash
# Fail when a Rust file of the crates is neither a crate root nor declared as a
# module. An orphan file compiles for nobody: it rots silently (stale code, dead
# tests) and escapes both clippy and the test runner. A file counts as declared
# when some source file resolves to it through a `mod <name>;` declaration or a
# `#[path = "..."]` include, following the same resolution rules rustc uses.
# Every crate directory of the repository (nails-*/), every crate of the side
# workspaces (setup/ and gui/) and the fuzz crate (fuzz/) is checked, so a new
# crate needs no edit here: its src/ tree and the tests/, benches/ and examples/
# trees it has, and the fuzz crate's fuzz_targets/. A crate root is a file that
# Cargo builds as a target of its own: src/lib.rs and src/main.rs, each *.rs and
# each */main.rs directly in src/bin/, tests/, benches/ or examples/ (a binary,
# an integration test, a benchmark, an example), and each fuzz target that a
# [[bin]] table of fuzz/Cargo.toml names. Every other file, a lib.rs or a
# main.rs further down among them, is a module that needs its `mod`. It checks
# the repository it lives in, or the directory given as the only argument.

set -euo pipefail

# The physical path: realpath resolves a `#[path]` include to one, and it must
# match the paths find reports below.
REPO_ROOT="$(cd "${1:-$(dirname "$0")/..}" && pwd -P)"
SOURCE_ROOTS=("$REPO_ROOT"/nails-*/src "$REPO_ROOT"/setup/*/src "$REPO_ROOT"/gui/*/src "$REPO_ROOT"/fuzz/src)
FUZZ_TARGETS="$REPO_ROOT/fuzz/fuzz_targets"
FUZZ_MANIFEST="$REPO_ROOT/fuzz/Cargo.toml"

# A pattern that matches nothing stays as written, and find fails on it inside
# the process substitutions below without failing the script, which would then
# report no orphans; refuse a missing tree instead.
for root in "${SOURCE_ROOTS[@]}"; do
  if [ ! -d "$root" ]; then
    echo "ERROR: no Rust source tree at ${root#"$REPO_ROOT"/}" >&2
    exit 1
  fi
done

# The crate roots, keyed by the path find reports for each.
declare -A CRATE_ROOTS=()
add_crate_roots() {
  local file
  for file in "$@"; do
    if [ -f "$file" ]; then
      CRATE_ROOTS["$file"]=1
    fi
  done
}

for root in "${SOURCE_ROOTS[@]}"; do
  add_crate_roots "$root"/lib.rs "$root"/main.rs "$root"/bin/*.rs "$root"/bin/*/main.rs
done

# The trees of the other targets. A crate may have none of them, so only those
# that exist are scanned.
TARGET_ROOTS=()
for root in "$REPO_ROOT"/{nails-*,setup/*,gui/*}/{tests,benches,examples}; do
  if [ -d "$root" ]; then
    TARGET_ROOTS+=("$root")
    add_crate_roots "$root"/*.rs "$root"/*/main.rs
  fi
done

# Cargo builds no file of fuzz_targets/ on its own: the fuzz targets are the
# paths of the [[bin]] tables of fuzz/Cargo.toml, read as check-fuzz-targets.sh
# reads them.
if [ -d "$FUZZ_TARGETS" ]; then
  if [ ! -f "$FUZZ_MANIFEST" ]; then
    echo "ERROR: no fuzz/Cargo.toml names the targets in fuzz/fuzz_targets" >&2
    exit 1
  fi
  TARGET_ROOTS+=("$FUZZ_TARGETS")
  in_bin=0
  while IFS= read -r line; do
    case "$line" in
      '[[bin]]') in_bin=1 ;;
      '['*) in_bin=0 ;;
      *)
        if [ "$in_bin" = 1 ] &&
          [[ "$line" =~ ^[[:space:]]*path[[:space:]]*=[[:space:]]*\"([^\"]+)\" ]]; then
          CRATE_ROOTS["$(realpath -m "$REPO_ROOT/fuzz/${BASH_REMATCH[1]}")"]=1
        fi
        ;;
    esac
  done < "$FUZZ_MANIFEST"
fi

# Whether `file` is a crate root, which rustc reaches without a `mod`. A crate
# root resolves the modules it declares beside itself, as a mod.rs does.
is_crate_root() {
  [ -n "${CRATE_ROOTS[$1]:-}" ]
}

# Resolve a `mod <module_name>;` (optionally carrying a `#[path = "..."]`
# attribute) declared in `current_file` to the concrete file it names, setting
# RESOLVED to it on success. No subshell: it runs once a declaration.
resolve_module_file() {
  local current_file="$1"
  local module_name="$2"
  local path_attr="${3:-}"
  local current_dir current_name stem candidate

  RESOLVED=""
  current_dir="${current_file%/*}"

  if [ -n "$path_attr" ]; then
    candidate="$(realpath -m "$current_dir/$path_attr")"
    if [ -f "$candidate" ]; then
      RESOLVED="$candidate"
      return 0
    fi
    return 1
  fi

  current_name="${current_file##*/}"
  if [ "$current_name" = "mod.rs" ] || is_crate_root "$current_file"; then
    for candidate in "$current_dir/$module_name.rs" "$current_dir/$module_name/mod.rs"; do
      if [ -f "$candidate" ]; then
        RESOLVED="$candidate"
        return 0
      fi
    done
    return 1
  fi

  stem="${current_name%.rs}"
  for candidate in "$current_dir/$stem/$module_name.rs" "$current_dir/$stem/$module_name/mod.rs"; do
    if [ -f "$candidate" ]; then
      RESOLVED="$candidate"
      return 0
    fi
  done
  return 1
}

# Every file that a file references via `mod`/`#[path]` declarations. A
# `#[path = "..."]` attribute on the line(s) before a `mod` applies to it. One
# grep reads every file and keeps only the lines that can be either (any
# other line the loop would ignore), each prefixed with its file and a NUL.
path_attr_regex='^[[:space:]]*#\[path[[:space:]]*=[[:space:]]*"([^"]+)"\]'
module_decl_regex='^[[:space:]]*(pub([[:space:]]*\([^)]*\))?[[:space:]]+)?mod[[:space:]]+([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*;'
declare -A REFERENCED=()
mapfile -d '' -t RUST_FILES < <(find "${SOURCE_ROOTS[@]}" "${TARGET_ROOTS[@]}" -type f -name '*.rs' -print0)
current=""
pending_path=""
while IFS= read -r -d '' file && IFS= read -r line; do
  if [ "$file" != "$current" ]; then
    current="$file"
    pending_path=""
  fi
  if [[ "$line" =~ $path_attr_regex ]]; then
    pending_path="${BASH_REMATCH[1]}"
    continue
  fi
  if [[ "$line" =~ $module_decl_regex ]]; then
    if resolve_module_file "$file" "${BASH_REMATCH[3]}" "$pending_path"; then
      REFERENCED["$RESOLVED"]=1
    fi
    pending_path=""
  fi
done < <(if [ "${#RUST_FILES[@]}" -gt 0 ]; then grep -HZE 'mod|#\[path' "${RUST_FILES[@]}" || true; fi)

ORPHANS=""
while IFS= read -r file; do
  [ -n "$file" ] || continue
  # Crate roots are entry points; rustc never reaches them through a `mod`.
  if is_crate_root "$file"; then
    continue
  fi
  if [ -z "${REFERENCED[$file]:-}" ]; then
    ORPHANS="${ORPHANS}  ${file#"$REPO_ROOT"/}\n"
  fi
done < <(find "${SOURCE_ROOTS[@]}" "${TARGET_ROOTS[@]}" -type f -name '*.rs' | sort)

if [ -n "$ORPHANS" ]; then
  echo "ERROR: the following Rust source files are not declared as modules anywhere:"
  echo ""
  printf "%b" "$ORPHANS"
  echo ""
  echo "Declare each file with 'mod <name>;' (or '#[path = \"...\"] mod <name>;') from a"
  echo "reachable module, or delete it if it is dead."
  exit 1
fi

echo "All Rust source files are declared as modules."
exit 0
