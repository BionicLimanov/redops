#!/usr/bin/env bash
# ============================================================================
# RedOps installer for Termux (Android) — v0.2 (repo-verified 2026-12-21)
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

say()  { printf '\n=== %s ===\n' "$1"; }
ok()   { printf '  [OK]   %s\n' "$1"; }
miss() { printf '  [MISS] %s\n' "$1"; }
note() { printf '  [..]   %s\n' "$1"; }

if ! command -v pkg >/dev/null 2>&1; then
  echo "[!] This does not look like Termux (pkg not found). Aborting."
  exit 1
fi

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

# ----------------------------------------------------------------------------
if [ "$FULL" = "1" ]; then
  say "Phase 2b: build dependencies (--full)"
  BUILD_PKGS="clang make autoconf automake libtool pkg-config perl m4 \
libpcap openssl sqlite pcre2 zlib libbsd meson ninja"
  for p in $BUILD_PKGS; do
    if pkg install -y "$p" >/dev/null 2>&1; then
      ok "$p"
    else
      miss "$p (build dependency unavailable)"
    fi
  done

  BUILD_DIR="$HOME/redops-build"
  mkdir -p "$BUILD_DIR"

  # generic autotools build helper; run with cwd = source root
  generic_build() {
    if   [ -f configure ];      then :
    elif [ -f autogen.sh ];     then ./autogen.sh            || return 1
    elif [ -f bootstrap ];      then ./bootstrap             || return 1
    elif [ -f bootupStrap.sh ]; then ./bootupStrap.sh        || return 1
    elif command -v autoreconf >/dev/null 2>&1; then autoreconf -i || return 1
    else return 1; fi
    [ -f configure ] || return 1
    ./configure --prefix="$PREFIX" "$@" || return 1
    make -j"$(nproc)" || return 1
    make install || return 1
  }

  say "Phase 3/3: source builds (--full, 10-40 min)"

  # --- aircrack-ng 1.7 (removed from official Termux repos) -----------------
  note "building aircrack-ng 1.7 ..."
  TARBALL="$BUILD_DIR/aircrack-ng-1.7.tar.gz"
  if [ ! -s "$TARBALL" ] || ! tar tzf "$TARBALL" >/dev/null 2>&1; then
    curl -sL -o "$TARBALL" \
      https://download.aircrack-ng.org/aircrack-ng-1.7.tar.gz || true
    if ! tar tzf "$TARBALL" >/dev/null 2>&1; then
      # identical GitHub release as mirror
      curl -sL -o "$TARBALL" \
        https://github.com/aircrack-ng/aircrack-ng/releases/download/1.7/aircrack-ng-1.7.tar.gz || true
    fi
  fi
  if tar tzf "$TARBALL" >/dev/null 2>&1; then
    ( cd "$BUILD_DIR" && rm -rf aircrack-ng-1.7 && tar xzf "$TARBALL" \
      && cd aircrack-ng-1.7 \
      && { [ -x ./configure ] || ./autogen.sh; } \
      && ./configure --prefix="$PREFIX" \
      && make -j"$(nproc)" && make install ) >/dev/null 2>&1 \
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
    miss "aircrack-ng tarball download failed (check network)"
  fi

  # --- reaver (t6x maintained fork) ------------------------------------------
  note "building reaver (t6x fork) ..."
  D="$BUILD_DIR/reaver-wps-fork-t6x"
  [ -d "$D/.git" ] || git clone --depth 1 \
    https://github.com/t6x/reaver-wps-fork-t6x "$D" >/dev/null 2>&1 \
    || miss "reaver clone failed"
  if [ -d "$D/.git" ]; then
    ( cd "$D/src" && generic_build ) >/dev/null 2>&1 \
      && ok "reaver built" || miss "reaver build failed"
  fi

  # --- bully (WPS alternative) ------------------------------------------------
  note "building bully ..."
  D="$BUILD_DIR/bully"
  [ -d "$D/.git" ] || git clone --depth 1 \
    https://github.com/dvidster/bully "$D" >/dev/null 2>&1 \
    || miss "bully clone failed"
  if [ -d "$D/.git" ]; then
    ( cd "$D" && generic_build ) >/dev/null 2>&1 \
      && ok "bully built" || miss "bully build failed"
  fi

  # --- hcxdumptool + hcxtools (pixie dust capture chain) ----------------------
  note "building hcxdumptool ..."
  D="$BUILD_DIR/hcxdumptool"
  [ -d "$D/.git" ] || git clone --depth 1 \
    https://github.com/ZerBecker/hcxdumptool "$D" >/dev/null 2>&1 \
    || miss "hcxdumptool clone failed"
  if [ -d "$D/.git" ]; then
    ( cd "$D" && generic_build ) >/dev/null 2>&1 \
      && ok "hcxdumptool built" || miss "hcxdumptool build failed"
  fi

  note "building hcxtools ..."
  D="$BUILD_DIR/hcxtools"
  [ -d "$D/.git" ] || git clone --depth 1 \
    https://github.com/ZerBecker/hcxtools "$D" >/dev/null 2>&1 \
    || miss "hcxtools clone failed"
  if [ -d "$D/.git" ]; then
    ( cd "$D" && generic_build ) >/dev/null 2>&1 \
      && ok "hcxtools built" || miss "hcxtools build failed"
  fi

  # --- bluez (experimental: removed from ALL Termux repos) --------------------
  note "building bluez (experimental — ell/udev missing, may fail) ..."
  if command -v meson >/dev/null 2>&1; then
    D="$BUILD_DIR/bluez"
    [ -d "$D/.git" ] || git clone --depth 1 \
      https://github.com/bluez/bluez "$D" >/dev/null 2>&1 \
      || miss "bluez clone failed"
    if [ -d "$D/.git" ]; then
      ( cd "$D" && meson setup build --prefix="$PREFIX" \
          -Dudev=false -Dsystemd=false -Dmandb=false >/dev/null 2>&1 \
        && meson compile -C build >/dev/null 2>&1 \
        && meson install -C build >/dev/null 2>&1 ) \
        && ok "bluez built (bluetoothctl/hcitool/l2ping available)" \
        || miss "bluez build failed (expected without ell/udev — BT module degrades)"
    fi
  else
    miss "bluez skipped (meson unavailable)"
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
  * Monitor mode / packet injection / raw sockets need ROOT on Android.
    Without root, pixie dust + deauth + ARP MITM degrade (RedOps says so
    honestly in its logs).
  * Wi-Fi scanning without root needs the Termux:API app (F-Droid) plus the
    termux-api package (installed above).
  * dsniff is gone upstream — RedOps bundles its own ARP/DNS spoofers
    (redops/tools/bundled_arpspoof.py, bundled_dnsspoof.py).
  * Bluetooth: bluez was removed from all Termux repos. Try
    `bash install.sh --full` (experimental build); otherwise the BT module
    degrades with a clear message.
  * LLM features:  ollama serve  +  ollama pull qwen3.5:0.8b
  * Verify everything on-device:  python3 redops.py --diagnose
NOTES

echo
echo "Done. Start RedOps with:  python3 redops.py"
exit 0
