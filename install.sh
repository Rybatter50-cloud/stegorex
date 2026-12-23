#!/usr/bin/env bash
# install.sh — bootstrap installer for stegorex (stegosaurus-rex).
#
# Installs the stegorex CLI via pipx (isolated venv) and optionally installs
# the optional native analysis tools (exiftool, ffmpeg, multimon-ng) through
# the system package manager.  stegorex degrades gracefully without them
# (checks are marked unavailable), so --no-native is always safe.
#
# Usage:
#   ./install.sh                     install 'stegosaurus-rex[tui]' from PyPI
#   ./install.sh --source .          install from a local path / VCS URL / spec
#   ./install.sh --cli-only          skip the TUI extra
#   ./install.sh --no-native         skip system package installation
#   ./install.sh --dry-run           print what would run, change nothing
set -euo pipefail

SOURCE_SPEC="stegosaurus-rex"
WITH_TUI=1
NATIVE=1
DRY_RUN=0

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] %s\n' "$*"
    else
        printf '  + %s\n' "$*"
        "$@"
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --source)    [ $# -ge 2 ] || die "--source needs a value"; SOURCE_SPEC="$2"; shift 2 ;;
        --cli-only)  WITH_TUI=0; shift ;;
        --no-native) NATIVE=0; shift ;;
        --dry-run)   DRY_RUN=1; shift ;;
        -h|--help)
            awk 'NR==1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "$0"
            exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done

[ "$WITH_TUI" -eq 1 ] && PACKAGE_SPEC="${SOURCE_SPEC}[tui]" || PACKAGE_SPEC="${SOURCE_SPEC}"

# ---------------------------------------------------------------- native tools
# Map each optional tool to its package name per package manager.
pkg_for() {  # pkg_for <tool> <manager>
    case "$1:$2" in
        exiftool:apt|exiftool:dnf|exiftool:yum|exiftool:zypper|exiftool:pacman|exiftool:brew|exiftool:apk)
            case "$2" in
                apt)    echo "libimage-exiftool-perl" ;;
                brew)   echo "exiftool" ;;
                dnf)    echo "perl-Image-ExifTool" ;;
                *)      echo "perl-image-exiftool" ;;  # yum/zypper/pacman/apk
            esac ;;
        ffmpeg:*) echo "ffmpeg" ;;
        multimon-ng:apt|multimon-ng:dnf|multimon-ng:yum|multimon-ng:pacman)
            echo "multimon-ng" ;;
        *) echo "" ;;  # not packaged for this manager (e.g. multimon-ng on brew/alpine)
    esac
}

install_native() {
    local mgr="$1" sudo_cmd="" tools tool pkg
    command -v "$mgr" >/dev/null 2>&1 || return 0
    [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo_cmd="sudo"

    case "$mgr" in
        apt)    set -- install -y ;;
        dnf)    set -- install -y ;;
        yum)    set -- install -y ;;
        zypper) set -- install -y --non-interactive ;;
        pacman) set -- -S --noconfirm ;;
        apk)    set -- add ;;
        brew)   set -- install ;;
    esac

    for tool in exiftool ffmpeg multimon-ng; do
        if command -v "$tool" >/dev/null 2>&1; then
            echo "  ✓ $tool already installed"
            continue
        fi
        pkg="$(pkg_for "$tool" "$mgr")"
        if [ -z "$pkg" ]; then
            echo "  ! $tool: no $mgr package known — install it manually or skip (--no-native)"
            continue
        fi
        echo "  installing $pkg ($mgr)"
        run $sudo_cmd "$mgr" "$@" "$pkg" || \
            echo "  ! failed to install $pkg via $mgr — stegorex will still run, affected checks report unavailable"
    done
}

# ------------------------------------------------------------------- the CLI
command -v pipx >/dev/null 2>&1 || \
    die "pipx not found. Install it first (e.g. 'python3 -m pip install --user pipx') or use 'python3 -m pip install --user ${PACKAGE_SPEC}' directly."

echo "==> Installing stegorex: ${PACKAGE_SPEC}"
if ! run pipx install --force "$PACKAGE_SPEC"; then
    die "pipx install failed for '${PACKAGE_SPEC}'. If the package is not yet on PyPI, re-run with --source <path-or-git-url>."
fi

if [ "$NATIVE" -eq 1 ]; then
    echo "==> Optional native analysis tools"
    if command -v apt-get >/dev/null 2>&1;      then install_native apt-get
    elif command -v dnf >/dev/null 2>&1;        then install_native dnf
    elif command -v yum >/dev/null 2>&1;        then install_native yum
    elif command -v pacman >/dev/null 2>&1;     then install_native pacman
    elif command -v zypper >/dev/null 2>&1;     then install_native zypper
    elif command -v apk >/dev/null 2>&1;        then install_native apk
    elif command -v brew >/dev/null 2>&1;       then install_native brew
    else
        echo "  ! no supported package manager found — install exiftool/ffmpeg/multimon-ng manually"
    fi
fi

# ------------------------------------------------------------------- verify
if [ "$DRY_RUN" -eq 0 ]; then
    echo "==> Verifying"
    PIPX_BIN="$(pipx environment --value PIPX_BIN_DIR 2>/dev/null || echo "$HOME/.local/bin")"
    if command -v stegorex >/dev/null 2>&1; then
        stegorex --version >/dev/null 2>&1 && echo "  ✓ stegorex is on PATH and runs" \
            || die "stegorex installed but not runnable — check your PATH (pipx: ~/.local/bin)"
    elif [ -x "$PIPX_BIN/stegorex" ]; then
        "$PIPX_BIN/stegorex" --version >/dev/null 2>&1 \
            && echo "  ✓ stegorex runs — add $PIPX_BIN to your PATH" \
            || die "stegorex installed but not runnable"
    else
        echo "  ! stegorex not found in $PIPX_BIN — check pipx output above"
    fi
    for tool in exiftool ffmpeg ffprobe multimon-ng; do
        command -v "$tool" >/dev/null 2>&1 && echo "  ✓ $tool" || echo "  – $tool not present (checks will be marked unavailable)"
    done
fi

echo "==> Done."