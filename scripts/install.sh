#!/bin/sh
# Install TBD from its latest release. No root, no package manager, no Python.
#
#   curl -fsSL https://raw.githubusercontent.com/Mahm0udhazem/TBD/main/scripts/install.sh | sh
#
# Linux gets the AppImage, unpacked into your own directory and run through a
# small wrapper, so it works whether or not the machine has FUSE. macOS has no
# build in the current releases, and this script says so instead of pretending.
set -eu

REPO="Mahm0udhazem/TBD"
PREFIX="${TBD_PREFIX:-$HOME/.local}"
LIB_DIR="$PREFIX/lib/tbd"
BIN_DIR="$PREFIX/bin"
BASE_URL="https://github.com/$REPO/releases/latest/download"

say() { printf '%s\n' "$*"; }
fail() { printf 'tbd install: %s\n' "$*" >&2; exit 1; }

need() {
    command -v "$1" >/dev/null 2>&1 || fail "$1 is required to install TBD."
}

os="$(uname -s)"
arch="$(uname -m)"

case "$os" in
    Linux) ;;
    Darwin)
        say "TBD has no macOS build in its current release: the macOS runner did"
        say "not produce one. Nothing has been installed."
        say ""
        say "From source instead, which works today on macOS with Python 3.9+:"
        say "  git clone https://github.com/$REPO && cd TBD"
        say "  python3 -m venv .venv && . .venv/bin/activate"
        say "  pip install psutil cryptography"
        say "  python TBD.py status"
        exit 1
        ;;
    *)
        fail "TBD ships Linux and Windows builds. On Windows use the installer from https://github.com/$REPO/releases"
        ;;
esac

[ "$arch" = "x86_64" ] || fail "no build for $arch; the release carries an x86_64 AppImage only."

need curl

say "Downloading TBD from $BASE_URL ..."
mkdir -p "$LIB_DIR" "$BIN_DIR"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fL --progress-bar "$BASE_URL/TBD-x86_64.AppImage" -o "$tmp/TBD.AppImage" \
    || fail "could not download the release asset."

# An AppImage is a squashfs image with a fixed header; check it is one before
# putting it anywhere that runs.
head -c 4 "$tmp/TBD.AppImage" | grep -q ELF || fail "the download is not an executable image."

mv "$tmp/TBD.AppImage" "$LIB_DIR/TBD.AppImage"
chmod +x "$LIB_DIR/TBD.AppImage"

cat > "$BIN_DIR/tbd" <<'WRAPPER'
#!/bin/sh
# Run the TBD AppImage. Without FUSE, extract and run instead of failing.
self="$(dirname "$(readlink -f "$0")")"
image="$self/../lib/tbd/TBD.AppImage"
if [ -r /dev/fuse ] && [ -w /dev/fuse ]; then
    exec "$image" "$@"
fi
APPIMAGE_EXTRACT_AND_RUN=1 exec "$image" "$@"
WRAPPER
chmod +x "$BIN_DIR/tbd"

say "Installed $BIN_DIR/tbd"
version="$("$BIN_DIR/tbd" --version 2>/dev/null | head -1 || true)"
if [ -n "$version" ]; then
    say "It runs: $version"
else
    say "The file is in place but did not answer --version here; run '$BIN_DIR/tbd status' to see why."
fi

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) say ""; say "Add it to your PATH: export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac
say ""
say "Next: tbd doctor    (says whether this machine can actually be protected)"
