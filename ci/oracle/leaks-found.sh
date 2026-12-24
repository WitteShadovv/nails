#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Whether a verdict fails on every trace plant-leaks.sh planted:
#
#   leaks-found.sh <verdict.json> <planted.json>
#
# The verdict must say `fail`, must not be blind (it saw the positive controls
# and every channel reported) and must name each planted trace as unexplained.
# Prints each trace it does not name. Exits 0 when all of that holds, 2 on a
# usage error and 1 on anything else, an empty list of traces and a file that is
# not one verdict (an empty one, say) included.
set -euo pipefail

if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ ! -f "$2" ]; then
  echo "usage: leaks-found.sh <verdict.json> <planted.json>" >&2
  exit 2
fi
# shellcheck disable=SC2016  # the $ names are jq's
missed=$(jq -rs --slurpfile planted "$2" '
  if length != 1 or (.[0] | type) != "object" then "not one verdict"
  else .[0] | if ($planted[0] | type) != "array" or ($planted[0] | length) == 0 then "no planted trace"
  elif .status != "fail" then "the verdict says \(.status), not fail"
  elif .blind != false then "the verdict is blind"
  else
    [.failures[] | select(.kind == "unexplained_residue")] as $found
    | $planted[0][] | . as $leak
    | select(any($found[];
        .tool == $leak.tool
        and ($leak.path == null or .path == $leak.path)
        and (.field | contains($leak.holds))) | not)
    | "\(.tool) did not report \(.path // "") \(.holds)"
  end end' "$1")
if [ -n "$missed" ]; then
  echo "leaks-found: $missed" >&2
  exit 1
fi
