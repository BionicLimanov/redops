#!/usr/bin/env bash
# ============================================================================
# RedOps installer for Termux (Android) — v0.3 (login-free sources)
#
# Termux split its packages across repos and removed several classic
# offensive tools. This installer is organised in tiers:
#
#   Tier 1 (default)  : repo packages that EXIST (verified against
#                       packages.termux.dev on 2026-12-21)
#   Tier 2 (--full)   : source builds for tools removed upstream:
#                       aircrack-ng, reaver, bully, hcxdumptool, hcxtools,
#                       experimental bluez
#   Tier 3 (builtin)  : RedOps bundled Python fallbacks (redops/tools/)
#                       replace dsniff (arpspoof/dnsspoof) — nothing to install
#
# Source fetching is LOGIN-FREE by design:
#   * GitHub archives are downloaded as plain tarballs via codeload
#     (curl never asks for credentials), verified with `tar tzf`.
#   * `git clone` is only a fallback and runs with
#     GIT_TERMINAL_PROMPT=0 so a dead repo fails fast instead of
#     prompting for a GitHub login.
#
# Usage:
#   bash install.sh          # fast tier (~2-5 min)
#   bash install.sh --full   # deep tier (+10-40 min of source builds)
# ============================================================================
set -u

FULL=0
[ "${1:-}" = "--full" ] && FULL=1

# autotools/m4 need a writable TMPDIR (/tmp does not exist on Android)
export TMPDIR="${TMPDIR:-$PREFIX/tmp}"
mkdir -p "$TMPDIR"

# Colour output when (and only when) attached to a terminal and NO_COLOR is
# unset. Piped output (e.g. streamed into a session log) stays clean.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  C_OK='\033[32m'; C_MISS='\033[31m'; C_NOTE='\033[33m'
  C_HEAD='\033[1;36m'; C_OFF='\033[0m'
else
  C_OK=''; C_MISS=''; C_NOTE=''; C_HEAD=''; C_OFF=''
fi

say()  { printf "\n${C_HEAD}=== %s ===${C_OFF}\n" "$1"; }
ok()   { printf "  ${C_OK}[OK]${C_OFF}   %s\n" "$1"; }
miss() { printf "  ${C_MISS}[MISS]${C_OFF} %s\n" "$1"; }
note() { printf "  ${C_NOTE}[..]${C_OFF}   %s\n" "$1"; }

if ! command -v pkg >/dev/null 2>&1; then
  echo "[!] This does not look like Termux (pkg not found). Aborting."
  exit 1
fi

# ----------------------------------------------------------------------------
# login-free source helpers
# ----------------------------------------------------------------------------
# gh_archive <org/repo> <ref> <outfile>
#   Download a GitHub archive as tar.gz over plain HTTPS (codeload never
#   prompts for credentials) and verify it is a readable gzip archive.
gh_archive() {
  local repo="$1" ref="$2" out="$3"
  curl -fsSL --retry 2 --connect-timeout 15 -o "$out" \
    "https://codeload.github.com/${repo}/tar.gz/${ref}" || return 1
  tar tzf "$out" >/dev/null 2>&1 || return 1
  return 0
}

# gh_clone <git-url> <dest>
#   Clone without ever prompting for a username (GIT_TERMINAL_PROMPT=0),
#   so a 404/dead repo fails fast instead of asking to "log in".
gh_clone() {
  GIT_TERMINAL_PROMPT=0 git clone --depth 1 "$1" "$2" >/dev/null 2>&1
}

# fetch_src <dest> <org/repo> <ref>
#   Tarball first (login-free), git clone as fallback. Sets $FETCHED=1 on
#   success. Leaves the extracted tree in <dest>.
FETCHED=0
fetch_src() {
  local dest="$1" repo="$2" ref="$3"
  FETCHED=0
  [ -d "$dest" ] && { FETCHED=1; return 0; }
  rm -rf "$dest"
  local tgz="$BUILD_DIR/${repo##*/}.tar.gz"
  if gh_archive "$repo" "$ref" "$tgz"; then
    mkdir -p "$dest"
    if tar xzf "$tgz" -C "$dest" --strip-components=1 >/dev/null 2>&1; then
      FETCHED=1
      return 0
    fi
  fi
  if gh_clone "https://github.com/${repo}" "$dest"; then
    [ -d "$dest/.git" ] && { FETCHED=1; return 0; }
  fi
  return 1
}

# build_makefile <dir> <bin...>
#   For projects with a plain Makefile (no configure): run make, then copy
#   the produced binaries into $PREFIX/bin.
build_makefile() {
  local dir="$1"; shift
  ( cd "$dir" && make -j"$(nproc 2>/dev/null || echo 2)" ) >/dev/null 2>&1 || return 1
  local b installed=0
  for b in "$@"; do
    if   [ -f "$dir/$b" ];    then install -m 755 "$dir/$b"    "$PREFIX/bin/$b" && installed=1
    elif [ -f "$dir/src/$b" ]; then install -m 755 "$dir/src/$b" "$PREFIX/bin/$b" && installed=1
    fi
  done
  [ "$installed" = "1" ]
}

# ----------------------------------------------------------------------------
say "Phase 1/3: repos + package lists"
# ----------------------------------------------------------------------------
pkg update -y >/dev/null 2>&1 || note "pkg update failed (continuing)"

# Subscribe to the official root repo (iptables/tcpdump/iw/pixiewps/...)
if ! command -v iptables >/dev/null 2>&1; then
  if pkg install -y root-repo >/dev/null 2>&1; then
    ok "root-repo subscribed (deb .../apt/termux-root root stable)"
    pkg update -y >/dev/null 2>&1 || true
  else
    miss "root-repo subscription failed"
  fi
fi

# ----------------------------------------------------------------------------
say "Phase 2/3: install repo packages (tier 1)"
# ----------------------------------------------------------------------------
# Verified available 2026-12-21 in termux-main / termux-root:
MAIN_PKGS="nmap net-tools dnsutils termux-api iproute2 git curl wget"
ROOT_PKGS="iptables tcpdump iw wireless-tools wpa-supplicant pixiewps"

for p in $MAIN_PKGS $ROOT_PKGS; do
  if pkg install -y "$p" >/dev/null 2>&1; then
    ok "$p"
  else
    miss "$p (could not install)"
  fi
done

# OSINT phone tracker: `phonenumbers` is pure Python but NOT in the Termux
# repos, so install it via pip best effort. Without it the RedOps OSINT
# module still works through its built-in offline fallback engine.
if command -v pip >/dev/null 2>&1; then
  if pip install phonenumbers >/dev/null 2>&1; then
    ok "phonenumbers (OSINT phone tracker, full metadata)"
  else
    miss "phonenumbers (OSINT phone tracker will use offline fallback)"
  fi
else
  pkg install -y python-pip >/dev/null 2>&1 && \
    pip install phonenumbers >/dev/null 2>&1 \
    && ok "phonenumbers (OSINT phone tracker)" \
    || miss "pip unavailable (OSINT phone tracker uses offline fallback)"
fi

# ----------------------------------------------------------------------------
if [ "$FULL" = "1" ]; then
  say "Phase 2b: build dependencies (--full)"
  BUILD_PKGS="clang make autoconf automake libtool pkg-config perl m4 \
libpcap openssl sqlite pcre2 zlib libbsd ninja"
  for p in $BUILD_PKGS; do
    if pkg install -y "$p" >/dev/null 2>&1; then
      ok "$p"
    else
      miss "$p (build dependency unavailable)"
    fi
  done

  BUILD_DIR="$HOME/redops-build"
  mkdir -p "$BUILD_DIR"

  say "Phase 3/3: source builds (--full, login-free tarballs first)"

  # --- aircrack-ng 1.7 (removed from official Termux repos) -----------------
  note "building aircrack-ng 1.7 ..."
  TARBALL="$BUILD_DIR/aircrack-ng-1.7.tar.gz"
  ACQ=0
  if [ -s "$TARBALL" ] && tar tzf "$TARBALL" >/dev/null 2>&1; then
    ACQ=1
  else
    curl -fsSL --retry 2 -o "$TARBALL" \
      https://download.aircrack-ng.org/aircrack-ng-1.7.tar.gz && \
      tar tzf "$TARBALL" >/dev/null 2>&1 && ACQ=1
    if [ "$ACQ" = "0" ]; then
      curl -fsSL --retry 2 -o "$TARBALL" \
        https://github.com/aircrack-ng/aircrack-ng/releases/download/1.7/aircrack-ng-1.7.tar.gz && \
        tar tzf "$TARBALL" >/dev/null 2>&1 && ACQ=1
    fi
    if [ "$ACQ" = "0" ]; then
      # login-free GitHub archive mirror
      gh_archive aircrack-ng/aircrack-ng refs/tags/1.7 "$TARBALL" && ACQ=1
    fi
  fi
  if [ "$ACQ" = "1" ]; then
    ( cd "$BUILD_DIR" && rm -rf aircrack-ng-1.7 && mkdir -p aircrack-ng-1.7 \
      && tar xzf "$TARBALL" -C aircrack-ng-1.7 --strip-components=1 \
      && cd aircrack-ng-1.7 \
      && { [ -x ./configure ] || ./autogen.sh; } \
      && ./configure --prefix="$PREFIX" \
      && make -j"$(nproc 2>/dev/null || echo 2)" && make install ) >/dev/null 2>&1 \
      && ok "aircrack-ng built & installed" || miss "aircrack-ng build failed"
    # IMPORTANT: airodump-ng/aireplay-ng/airmon-ng install into $PREFIX/sbin
    # which is NOT on Termux's PATH -> symlink them into bin/ so RedOps and
    # the user can actually reach them.
    for f in airodump-ng aireplay-ng airmon-ng airbase-ng; do
      if [ -x "$PREFIX/sbin/$f" ]; then
        ln -sf "$PREFIX/sbin/$f" "$PREFIX/bin/$f" && ok "symlinked $f into PATH"
      fi
    done
  else
    miss "aircrack-ng download failed (check network)"
  fi

  # --- reaver (t6x maintained fork) ------------------------------------------
  note "building reaver (t6x fork) ..."
  D="$BUILD_DIR/reaver"
  if fetch_src "$D" "t6x/reaver-wps-fork-t6x" "refs/heads/master"; then
    ( cd "$D/src" && { [ -x ./configure ] || autoreconf -i; } \
      && ./configure --prefix="$PREFIX" \
      && make -j"$(nproc 2>/dev/null || echo 2)" && make install ) >/dev/null 2>&1 \
      && ok "reaver built" || miss "reaver build failed"
  else
    miss "reaver source fetch failed (tarball + clone)"
  fi

  # --- bully (kimocoder maintained fork; plain Makefile, no configure) -------
  note "building bully (kimocoder fork) ..."
  D="$BUILD_DIR/bully"
  if fetch_src "$D" "kimocoder/bully" "refs/tags/1.4-00"; then
    build_makefile "$D" bully && ok "bully built" || miss "bully build failed"
  else
    miss "bully source fetch failed (tarball + clone)"
  fi

  # --- hcxdumptool + hcxtools (pixie dust capture chain) ----------------------
  note "building hcxdumptool (ZerBea) ..."
  D="$BUILD_DIR/hcxdumptool"
  if fetch_src "$D" "ZerBea/hcxdumptool" "refs/heads/master"; then
    build_makefile "$D" hcxdumptool && ok "hcxdumptool built" \
      || miss "hcxdumptool build failed"
  else
    miss "hcxdumptool source fetch failed (tarball + clone)"
  fi

  note "building hcxtools (ZerBea) ..."
  D="$BUILD_DIR/hcxtools"
  if fetch_src "$D" "ZerBea/hcxtools" "refs/heads/master"; then
    build_makefile "$D" hcxpcapngtool hcxpcaptool hcxhashtool \
      && ok "hcxtools built" || miss "hcxtools build failed"
  else
    miss "hcxtools source fetch failed (tarball + clone)"
  fi

  # --- bluez (experimental: removed from ALL Termux repos) --------------------
  # bluez needs meson + ell; neither is in termux repos. Best effort:
  # meson via pip (pure python), ell via kernel.org git (no login).
  note "building bluez (experimental — needs meson via pip + ell) ..."
  if ! command -v meson >/dev/null 2>&1; then
    pkg install -y python-pip >/dev/null 2>&1 || true
    pip install meson >/dev/null 2>&1 || pip install --user meson >/dev/null 2>&1 || true
  fi
  if command -v meson >/dev/null 2>&1; then
    D="$BUILD_DIR/ell"
    if gh_clone "https://git.kernel.org/pub/scm/libs/ell/ell.git" "$D"; then
      ( cd "$D" && meson setup build --prefix="$PREFIX" >/dev/null 2>&1 \
        && meson compile -C build >/dev/null 2>&1 \
        && meson install -C build >/dev/null 2>&1 ) \
        && ok "ell installed (bluez dependency)" || note "ell build failed"
    else
      note "ell fetch failed"
    fi
    D="$BUILD_DIR/bluez"
    if fetch_src "$D" "bluez/bluez" "refs/heads/master"; then
      ( cd "$D" && meson setup build --prefix="$PREFIX" \
          -Dudev=false -Dsystemd=false -Dmandb=false >/dev/null 2>&1 \
        && meson compile -C build >/dev/null 2>&1 \
        && meson install -C build >/dev/null 2>&1 ) \
        && ok "bluez built (bluetoothctl/hcitool/l2ping available)" \
        || miss "bluez build failed (BT module degrades)"
    fi
  else
    miss "bluez skipped (meson unavailable, pip install meson failed)"
  fi
fi

# ----------------------------------------------------------------------------
say "Verification"
# ----------------------------------------------------------------------------
for tool in nmap iptables tcpdump iw pixiewps termux-wifi-scaninfo \
            aireplay-ng airodump-ng reaver bully hcxdumptool \
            hcxpcapngtool hcxpcaptool bluetoothctl; do
  if command -v "$tool" >/dev/null 2>&1; then
    ok "$tool"
  else
    miss "$tool"
  fi
done

cat <<'NOTES'

=== Notes ===
  * Sources are fetched LOGIN-FREE: GitHub tarballs via codeload first,
    `git clone` (GIT_TERMINAL_PROMPT=0, never asks for a username) only as
    fallback. A dead repo fails fast with [MISS], it never blocks on login.
  * Monitor mode / packet injection / raw sockets need ROOT on Android.
    Without root, pixie dust + deauth + ARP MITM degrade (RedOps says so
    honestly in its logs).
  * Wi-Fi scanning without root needs the Termux:API app (F-Droid) plus the
    termux-api package (installed above).
  * dsniff is gone upstream — RedOps bundles its own ARP/DNS spoofers
    (redops/tools/bundled_arpspoof.py, bundled_dnsspoof.py).
  * Bluetooth: bluez was removed from all Termux repos. Try
    `bash install.sh --full` (experimental: meson via pip + ell + bluez);
    otherwise the BT module degrades with a clear message.
  * LLM features:  ollama serve  +  ollama pull qwen3.5:0.8b
  * Verify everything on-device:  python3 redops.py --diagnose
NOTES

echo
echo "Done. Start RedOps with:  python3 redops.py"
exit 0