#!/usr/bin/env bash
# Sign the archive of a draft release, so that `nails update` takes it.
#
#   scripts/sign-release.sh vX.Y.Z <minisign secret key file>
#
# Run it from a checkout of the tag, on the computer that holds the release
# key. It downloads the archive from the draft and checks its build provenance
# as docs/verify-release.md does. Then it signs the archive with the comment
# `nails <version>`, checks that signature against the public keys of the tag
# as `nails update` does, and adds it to the draft as <archive>.minisig and
# update.minisig. minisign asks for the key's password. It needs gh, cosign and
# minisign 0.10 or newer.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 vX.Y.Z <minisign secret key file>" >&2
  exit 2
fi
tag=$1
key=$(realpath -- "$2")
repo=WitteShadovv/nails
cd "$(dirname "$0")/.."
source=$PWD
if [ "$(git rev-parse HEAD)" != "$(git rev-parse "refs/tags/$tag^{commit}")" ]; then
  echo "error: check out $tag first" >&2
  exit 1
fi
# An older one signs in a form that `nails update` refuses, and its -V takes it.
version=$(minisign -v)
if [ "$(printf '%s\n' 0.10 "${version#minisign }" | sort -V | head -n 1)" != 0.10 ]; then
  echo "error: this is $version, and the signature needs minisign 0.10 or newer" >&2
  exit 1
fi
archive=nails-${tag#v}-x86_64-unknown-linux-musl.tar.gz

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
gh release download "$tag" --repo "$repo" \
  --pattern "$archive" --pattern provenance.sigstore.json
cosign verify-blob-attestation \
  --bundle provenance.sigstore.json \
  --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag" \
  --check-claims=true \
  "$archive"

minisign -S -s "$key" -m "$archive" -x update.minisig -t "nails ${tag#v}"
signed=no
while read -r public; do
  case "$public" in "" | "#"*) continue ;; esac
  if minisign -V -H -q -P "$public" -m "$archive" -x update.minisig; then signed=yes; fi
done < "$source/nails-kexec/src/release-keys.txt"
if [ "$signed" != yes ]; then
  echo "error: \`nails update\` would refuse this signature: no key in nails-kexec/src/release-keys.txt made it in the form it needs" >&2
  exit 1
fi
cp update.minisig "$archive.minisig"
gh release upload "$tag" --repo "$repo" update.minisig "$archive.minisig"
echo "Signed $archive. Publish the draft when its notes are right."
