#!/bin/sh
# Builds the preview CLI that the desktop app carries inside its bundle: one archive per
# Mac architecture, and a checksums.txt with the SHA-256 of each. The release-preview
# workflow runs this and uploads the result. Run it locally to see what a release holds.
#
#   scripts/build-preview.sh <version> [output directory, default dist/preview]
#
# The build turns off `doppler update` and the version check, since the app updates this
# CLI with itself. It also names the CLI doppler-agent, so it can sit on the PATH beside
# an official doppler without replacing it. Its help, completion scripts and hints use
# that name. It still keeps its files in ~/.doppler and reads the DOPPLER_ variables.
#
# The archive names and the binary's name inside them are the ones the app's
# src-tauri/prepare-cli.sh downloads and extracts. Change them together with that script.
set -eu

version="${1:-}"
out="${2:-dist/preview}"
name="doppler-agent"

fail() { printf 'build-preview: %s\n' "$*" >&2; exit 1; }

# The version is three numbers joined by dots, with nothing else on any line.
case "$version" in
  *[!0-9.]* | .* | *. | *..* | *.*.*.*) fail "usage: $0 <version as X.Y.Z> [output directory]" ;;
  *.*.*) ;;
  *) fail "usage: $0 <version as X.Y.Z> [output directory]" ;;
esac
if ! [ -f go.mod ] || ! [ -f main.go ]; then
  fail "run this from the root of the CLI repository"
fi
if [ -e "$out" ] && [ -n "$(find "$out" -mindepth 1 -maxdepth 1)" ]; then
  fail "${out} is not empty. Remove it or name another directory."
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$out"

for arch in arm64 amd64; do
  mkdir -p "${tmp}/${arch}"
  CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X github.com/DopplerHQ/cli/pkg/version.ProgramVersion=v${version} -X github.com/DopplerHQ/cli/pkg/version.SelfUpdate=false -X github.com/DopplerHQ/cli/pkg/version.ProgramName=${name}" \
    -o "${tmp}/${arch}/${name}" .
  cp LICENSE "${tmp}/${arch}/LICENSE"
  tar -czf "${out}/${name}_${version}_macOS_${arch}.tar.gz" -C "${tmp}/${arch}" "$name" LICENSE
done

(cd "$out" && shasum -a 256 -- *.tar.gz > checksums.txt && cat checksums.txt)
