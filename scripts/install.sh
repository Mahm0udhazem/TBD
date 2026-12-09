#!/bin/sh
# Install TBD from its latest release. No root, no package manager, no Python.
#
#   curl -fsSL https://raw.githubusercontent.com/Mahm0udhazem/TBD/main/scripts/install.sh | sh
#
# Linux gets the AppImage, unpacked into your own directory and run through a
# small wrapper, so it works whether or not the machine has FUSE. macOS gets
# TBD.app copied into ~/Applications. Windows uses the installer from the
# releases page, which this script points at rather than pretending to run.
set -eu

REPO="Mahm0udhazem/TBD"
PREFIX="${TBD_PREFIX:-$HOME/.local}"
LIB_DIR="$PREFIX/lib/tbd"
BIN_DIR="$PREFIX/bin"
BASE_URL="https://github.com/$REPO/releases/latest/download"

say() { printf '%s\n' "$*"; }
fail() { printf 'tbd install: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required to install TBD."; }

os="$(uname -s)"
arch="$(uname -m)"

case "$os" in
Linux)
    [ "$arch" = "x86_64" ] || fail "no build for $arch; the release carries an x86_64 AppImage only."
    need curl
    say "Downloading TBD from $BASE_URL ..."
    mkdir -p "$LIB_DIR" "$BIN_DIR"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    curl -fL --progress-bar "$BASE_URL/TBD-x86_64.AppImage" -o "$tmp/TBD.AppImage" \
        || fail "could not download the release asset."
    # An AppImage is an ELF with a squashfs tail; check the header before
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
    ;;
Darwin)
    need curl
    need hdiutil
    say "Downloading TBD.dmg from $BASE_URL ..."
    tmp="$(mktemp -d)"
    trap 'hdiutil detach -quiet "$tmp/mnt" 2>/dev/null || true; rm -rf "$tmp"' EXIT
    curl -fL --progress-bar "$BASE_URL/TBD.dmg" -o "$tmp/TBD.dmg" \
        || fail "could not download the release asset."
    # A UDIF disk image ends with a 512-byte trailer that starts with "koly".
    [ "$(tail -c 512 "$tmp/TBD.dmg" | head -c 4)" = "koly" ] || fail "the download is not a disk image."
    mkdir -p "$tmp/mnt"
    hdiutil attach -nobrowse -readonly -quiet -mountpoint "$tmp/mnt" "$tmp/TBD.dmg" \
        || fail "could not mount the disk image."
    app="$(find "$tmp/mnt" -maxdepth 1 -name '*.app' | head -1)"
    [ -n "$app" ] || fail "the disk image holds no application."
    dest="$HOME/Applications"
    mkdir -p "$dest"
    rm -rf "$dest/TBD.app"
    cp -R "$app" "$dest/" || fail "could not copy the application."
    # The build is not notarised, so macOS would hold it behind a quarantine
    # flag; clearing it is what makes the app open after a scripted install.
    xattr -dr com.apple.quarantine "$dest/TBD.app" 2>/dev/null || true
    hdiutil detach -quiet "$tmp/mnt" || true
    say "Installed $dest/TBD.app"
    say ""
    say "Open it:  open \"$dest/TBD.app\""
    say ""
    say "The .app is the desktop build. For the command line on macOS, run it"
    say "from source:"
    say "  git clone https://github.com/$REPO && cd TBD"
    say "  python3 -m venv .venv && . .venv/bin/activate"
    say "  pip install psutil cryptography"
    say "  python TBD.py doctor"
    ;;
*)
    say "TBD ships a Windows installer; this script does not run on $os."
    say ""
    say "Download and run:"
    say "  https://github.com/$REPO/releases/latest/download/TBD_Setup.exe"
    exit 1
    ;;
esac
