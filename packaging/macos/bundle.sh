#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build "GateLink VPN.app": the app (which is also the helper daemon), the helper's LaunchDaemon property
# list, and strongSwan with OpenSSL, moved into the bundle. Run from the repository root:
#
#     sh packaging/macos/bundle.sh
#
# Without settings the bundle is signed ad hoc: enough to look at it, not to register the helper or to give
# away. For a release:
#
#     IDENTITY="Developer ID Application: Name (TEAMID)"   sign with this certificate (hardened runtime,
#                                                          timestamp); the team id is compiled into the helper,
#                                                          which then serves only the app signed by that team
#     NOTARY_PROFILE=<name>                                notarize with this notarytool keychain profile
#                                                          (xcrun notarytool store-credentials <name>), staple,
#                                                          and make dist/GateLink-VPN-<version>.dmg
#     NOTARY_KEYCHAIN=<path>                               the keychain that holds the profile, when it is not
#                                                          the login keychain (the release workflow)
#
#     ARCHS="arm64 x86_64"                                 the processors the app runs on (this is the default:
#                                                          a universal app for Apple silicon and Intel)
#
# Needs: OpenSSL and strongSwan built for every processor (sh packaging/macos/build-engine.sh), the Rust
# target of every processor (rustup target add x86_64-apple-darwin), Xcode command line tools.
# Result: dist/GateLink VPN.app
# A library that needs a newer macOS than the app claims (Homebrew's OpenSSL does) stops a build with IDENTITY.
set -eu
ROOT=$(pwd)
[ -f "$ROOT/packaging/macos/bundle.sh" ] || { echo "run from the repository root" >&2; exit 1; }
APP_ID=de.makerspace-darmstadt.gatelinkvpn
NAME="GateLink VPN"
MINOS=${MACOSX_DEPLOYMENT_TARGET:-14.0}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
ARCHS=${ARCHS:-arm64 x86_64}
stage() { echo "$ROOT/target/strongswan-macos/stage-$1/opt/gatelinkvpn"; }
rust_target() { case "$1" in arm64) echo aarch64-apple-darwin ;; *) echo "$1-apple-darwin" ;; esac; }
PREFIX_LIB=/opt/gatelinkvpn/lib/ipsec
APP="$ROOT/dist/$NAME.app"
IDENTITY=${IDENTITY:-}
SOURCES=$(sh packaging/macos/engine-sources.sh)
for a in $ARCHS; do
    [ -x "$(stage "$a")/libexec/ipsec/charon" ] || { echo "no strongSwan for $a: sh packaging/macos/build-engine.sh" >&2; exit 1; }
    # built from the patches and plugins as they are now, not from older ones
    [ "$(cat "$ROOT/target/strongswan-macos/stage-$a/sources.sha256" 2>/dev/null)" = "$SOURCES" ] || {
        echo "the strongSwan for $a was built from other sources than are here now: sh packaging/macos/build-engine.sh" >&2; exit 1; }
done

TEAM=
if [ -n "$IDENTITY" ]; then
    TEAM=$(printf '%s' "$IDENTITY" | sed -n 's/.*(\([A-Z0-9]\{10\}\))$/\1/p')
    [ -n "$TEAM" ] || { echo "IDENTITY must end in the team id in parentheses" >&2; exit 1; }
fi

echo "== app (version $VERSION, $ARCHS, macOS $MINOS or later, team ${TEAM:-none: development build})"
BINS=
for a in $ARCHS; do
    t=$(rust_target "$a")
    if [ -n "$TEAM" ]; then
        MACOSX_DEPLOYMENT_TARGET=$MINOS GATELINKVPN_TEAM_ID=$TEAM cargo build --release -p gatelinkvpn --target "$t"
    else
        MACOSX_DEPLOYMENT_TARGET=$MINOS cargo build --release -p gatelinkvpn --target "$t"
    fi
    BINS="$BINS target/$t/release/gatelinkvpn"
done

rm -rf "$APP"
C="$APP/Contents"
SW="$C/Resources/strongswan"
mkdir -p "$C/MacOS" "$C/Resources" "$C/Library/LaunchDaemons"
sed -e "s/@VERSION@/$VERSION/g" -e "s/@MINOS@/$MINOS/g" packaging/macos/Info.plist > "$C/Info.plist"
# shellcheck disable=SC2086
lipo -create -output "$C/MacOS/gatelinkvpn" $BINS
cp packaging/macos/AppIcon.icns "$C/Resources/AppIcon.icns"
cp packaging/macos/de.makerspace-darmstadt.gatelinkvpn.helper.bundle.plist "$C/Library/LaunchDaemons/de.makerspace-darmstadt.gatelinkvpn.helper.plist"

echo "== licences"
# the app's, and those of what it carries: from the sources the engine was built from
L="$C/Resources/licenses"
mkdir -p "$L"
SW_SRC=$(ls -d "$ROOT"/target/strongswan-macos/strongswan-*/ | tail -1)
SSL_SRC=$(ls -d "$ROOT"/target/openssl-macos/src-"${ARCHS%% *}"/openssl-*/ | tail -1)
cp LICENSE "$L/LICENSE.txt"
cp NOTICE.md "$L/NOTICE.md"
cp THIRD-PARTY-NOTICES.txt "$L/THIRD-PARTY-NOTICES.txt"
cp LICENSES/Archway-MIT.txt "$L/Archway-MIT.txt"
cp "$SW_SRC/COPYING" "$L/strongswan-COPYING.txt"
cp "$SW_SRC/LICENSE" "$L/strongswan-LICENSE.txt"
cp "$SSL_SRC/LICENSE.txt" "$L/openssl-LICENSE.txt"
cp third_party/strongswan/README.md "$L/strongswan-changes.md"
cp crates/gui/assets/fonts/IBM-Plex-OFL.txt crates/gui/assets/fonts/Lucide-LICENSE.txt \
    crates/gui/assets/fonts/NotoEmoji-OFL.txt "$L/"

echo "== strongSwan and OpenSSL into the bundle"
# One tree per processor, laid out as in the bundle and with every reference to the build prefix or to
# OpenSSL's directory made relative to charon, the only executable; then each file of the trees is merged
# into one that holds all processors.
REL=@executable_path/../../lib/ipsec
PARTS=$ROOT/target/bundle-parts
rm -rf "$PARTS"
for a in $ARCHS; do
    STAGE=$(stage "$a")
    P=$PARTS/$a
    # the OpenSSL this strongSwan was built against
    SSL_LIB=$(otool -L "$STAGE/lib/ipsec/plugins/libstrongswan-openssl.so" | awk '$1 ~ /libcrypto\.3\.dylib$/ {print $1}' | xargs dirname)
    [ -f "$SSL_LIB/ossl-modules/legacy.dylib" ] || { echo "no OpenSSL with its legacy module in $SSL_LIB" >&2; exit 1; }
    mkdir -p "$P/libexec/ipsec" "$P/lib/ipsec/plugins" "$P/lib/ipsec/ossl-modules"
    cp "$STAGE/libexec/ipsec/charon" "$P/libexec/ipsec/"
    cp "$STAGE"/lib/ipsec/*.dylib "$P/lib/ipsec/"          # -L not needed: cp follows the version links
    cp "$STAGE"/lib/ipsec/plugins/*.so "$P/lib/ipsec/plugins/"
    cp "$SSL_LIB/libcrypto.3.dylib" "$P/lib/ipsec/"
    # OpenSSL's "legacy" module: MD4 for EAP-MSCHAPv2. The helper points OpenSSL at this directory.
    cp "$SSL_LIB/ossl-modules/legacy.dylib" "$P/lib/ipsec/ossl-modules/"
    chmod -R u+w "$P"
    # keep one file per library: the names the binaries ask for
    for f in "$P"/lib/ipsec/*.dylib; do
        case "$(basename "$f")" in *.0.dylib|libcrypto.3.dylib) ;; *) rm -f "$f" ;; esac
    done
    for f in "$P/libexec/ipsec/charon" "$P"/lib/ipsec/*.dylib "$P"/lib/ipsec/plugins/*.so "$P"/lib/ipsec/ossl-modules/*.dylib; do
        otool -L "$f" | awk '/^\t/ {print $1}' | while read -r dep; do
            case "$dep" in
                "$PREFIX_LIB"/*|"$SSL_LIB"/*|*/openssl*/lib/*) install_name_tool -change "$dep" "$REL/$(basename "$dep")" "$f" 2>/dev/null ;;
            esac
        done
        case "$f" in */ossl-modules/*) ;; *.dylib) install_name_tool -id "$REL/$(basename "$f")" "$f" 2>/dev/null ;; esac
        case "$(lipo -archs "$f")" in "$a") ;; *) echo "$f is not built for $a" >&2; exit 1 ;; esac
    done
done
first=$PARTS/${ARCHS%% *}
(cd "$first" && find . -type f) | while read -r rel; do
    mkdir -p "$SW/$(dirname "$rel")"
    set --
    for a in $ARCHS; do
        [ -f "$PARTS/$a/$rel" ] || { echo "$rel is missing in the $a build" >&2; exit 1; }
        set -- "$@" "$PARTS/$a/$rel"
    done
    lipo -create -output "$SW/$rel" "$@"
done
left=$(for f in "$SW/libexec/ipsec/charon" "$SW"/lib/ipsec/*.dylib "$SW"/lib/ipsec/plugins/*.so "$SW"/lib/ipsec/ossl-modules/*.dylib; do
    otool -L "$f" | awk '/^\t/ {print $1}'; done | grep -v -e '^@executable_path/' -e '^/usr/lib/' -e '^/System/' || true)
[ -z "$left" ] || { echo "libraries outside the bundle are still referenced:" >&2; echo "$left" >&2; exit 1; }
# a library built for a newer macOS than the app claims would fail to load there
newer=
for f in "$C/MacOS/gatelinkvpn" "$SW/libexec/ipsec/charon" "$SW"/lib/ipsec/*.dylib "$SW"/lib/ipsec/plugins/*.so "$SW"/lib/ipsec/ossl-modules/*.dylib; do
    # the highest of the file's processors
    min=$(otool -l "$f" | awk '/LC_BUILD_VERSION/{b=1} b && /minos/{print $2; b=0}' | sort -V | tail -1)
    if [ "$(printf '%s\n%s\n' "$min" "$MINOS" | sort -V | tail -1)" != "$MINOS" ]; then
        echo "WARNING: $(basename "$f") needs macOS $min, the app claims $MINOS"
        newer=1
    fi
done
if [ -n "$newer" ] && [ -n "$IDENTITY" ]; then
    echo "not signing a release that would not start on macOS $MINOS (see the top of this file)" >&2
    exit 1
fi

echo "== signing (${IDENTITY:-ad hoc})"
if [ -n "$IDENTITY" ]; then
    sign() { codesign --force --timestamp --options runtime --sign "$IDENTITY" "$@"; }
else
    sign() { codesign --force --sign - "$@"; }
fi
# inside out: libraries and plugins, charon, then the bundle with its main executable
for f in "$SW"/lib/ipsec/plugins/*.so "$SW"/lib/ipsec/ossl-modules/*.dylib "$SW"/lib/ipsec/*.dylib; do sign "$f"; done
sign --identifier de.makerspace-darmstadt.gatelinkvpn.charon "$SW/libexec/ipsec/charon"
sign --identifier "$APP_ID" "$APP"
codesign --verify --strict --deep "$APP"
codesign -dv "$APP" 2>&1 | grep -E "Identifier|TeamIdentifier|flags"

if [ -n "${NOTARY_PROFILE:-}" ]; then
    [ -n "$IDENTITY" ] || { echo "notarization needs IDENTITY" >&2; exit 1; }
    echo "== notarization"
    ZIP="$ROOT/dist/notarize.zip"
    ditto -c -k --keepParent "$APP" "$ZIP"
    xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" ${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"} --wait
    rm -f "$ZIP"
    xcrun stapler staple "$APP"
    spctl --assess --type execute -v "$APP"
    DMG="$ROOT/dist/GateLink-VPN-$VERSION.dmg"
    # the app, a link to Applications and the window's layout
    sh packaging/macos/dmg.sh "$APP" "$DMG"
    sign "$DMG"
    xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" ${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"} --wait
    xcrun stapler staple "$DMG"
    echo "built: $DMG"
fi
echo "built: $APP"
