#!/bin/sh
# Build "FG IPsec Client.app": the app (which is also the helper daemon), the helper's LaunchDaemon property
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
#                                                          and make dist/FG-IPsec-Client-<version>.dmg
#
# Needs: OpenSSL built for the oldest macOS the app supports (sh third_party/openssl/build-macos.sh), then
# strongSwan built against it for /opt/fgipsec into the staging directory (the first lines of
# packaging/macos/dev-install.sh), Xcode command line tools. Result: dist/FG IPsec Client.app
# A library that needs a newer macOS than the app claims (Homebrew's OpenSSL does) stops a build with IDENTITY.
set -eu
ROOT=$(pwd)
[ -f "$ROOT/packaging/macos/bundle.sh" ] || { echo "run from the repository root" >&2; exit 1; }
APP_ID=org.fgipsec.app
NAME="FG IPsec Client"
MINOS=${MACOSX_DEPLOYMENT_TARGET:-14.0}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
STAGE=$ROOT/target/strongswan-macos/stage/opt/fgipsec
PREFIX_LIB=/opt/fgipsec/lib/ipsec
APP="$ROOT/dist/$NAME.app"
IDENTITY=${IDENTITY:-}
[ -x "$STAGE/libexec/ipsec/charon" ] || { echo "build strongSwan first (see packaging/macos/dev-install.sh)" >&2; exit 1; }
# the OpenSSL this strongSwan was built against
SSL_LIB=$(otool -L "$STAGE/lib/ipsec/plugins/libstrongswan-openssl.so" | awk '$1 ~ /libcrypto\.3\.dylib$/ {print $1}' | xargs dirname)
[ -f "$SSL_LIB/ossl-modules/legacy.dylib" ] || { echo "no OpenSSL with its legacy module in $SSL_LIB" >&2; exit 1; }

TEAM=
if [ -n "$IDENTITY" ]; then
    TEAM=$(printf '%s' "$IDENTITY" | sed -n 's/.*(\([A-Z0-9]\{10\}\))$/\1/p')
    [ -n "$TEAM" ] || { echo "IDENTITY must end in the team id in parentheses" >&2; exit 1; }
fi

echo "== app (version $VERSION, macOS $MINOS or later, team ${TEAM:-none: development build})"
if [ -n "$TEAM" ]; then
    MACOSX_DEPLOYMENT_TARGET=$MINOS FGIPSEC_TEAM_ID=$TEAM cargo build --release -p fgipsec
else
    MACOSX_DEPLOYMENT_TARGET=$MINOS cargo build --release -p fgipsec
fi

rm -rf "$APP"
C="$APP/Contents"
SW="$C/Resources/strongswan"
mkdir -p "$C/MacOS" "$C/Library/LaunchDaemons" "$SW/libexec/ipsec" "$SW/lib/ipsec/plugins"
sed -e "s/@VERSION@/$VERSION/g" -e "s/@MINOS@/$MINOS/g" packaging/macos/Info.plist > "$C/Info.plist"
cp target/release/fgipsec "$C/MacOS/fgipsec"
cp packaging/macos/org.fgipsec.helper.bundle.plist "$C/Library/LaunchDaemons/org.fgipsec.helper.plist"

echo "== strongSwan and OpenSSL into the bundle"
cp "$STAGE/libexec/ipsec/charon" "$SW/libexec/ipsec/"
cp "$STAGE"/lib/ipsec/*.dylib "$SW/lib/ipsec/"          # -L not needed: cp follows the version links
cp "$STAGE"/lib/ipsec/plugins/*.so "$SW/lib/ipsec/plugins/"
cp "$SSL_LIB/libcrypto.3.dylib" "$SW/lib/ipsec/"
# OpenSSL's "legacy" module: MD4 for EAP-MSCHAPv2. The helper points OpenSSL at this directory.
mkdir -p "$SW/lib/ipsec/ossl-modules"
cp "$SSL_LIB/ossl-modules/legacy.dylib" "$SW/lib/ipsec/ossl-modules/"
chmod -R u+w "$SW"
# keep one file per library: the names the binaries ask for
for f in "$SW"/lib/ipsec/*.dylib; do
    case "$(basename "$f")" in *.0.dylib|libcrypto.3.dylib) ;; *) rm -f "$f" ;; esac
done
# every reference to the build prefix or to OpenSSL's directory becomes one relative to charon, the only executable
REL=@executable_path/../../lib/ipsec
for f in "$SW/libexec/ipsec/charon" "$SW"/lib/ipsec/*.dylib "$SW"/lib/ipsec/plugins/*.so "$SW"/lib/ipsec/ossl-modules/*.dylib; do
    otool -L "$f" | awk 'NR>1 {print $1}' | while read -r dep; do
        case "$dep" in
            "$PREFIX_LIB"/*|"$SSL_LIB"/*|*/openssl*/lib/*) install_name_tool -change "$dep" "$REL/$(basename "$dep")" "$f" 2>/dev/null ;;
        esac
    done
    case "$f" in */ossl-modules/*) ;; *.dylib) install_name_tool -id "$REL/$(basename "$f")" "$f" 2>/dev/null ;; esac
done
left=$(for f in "$SW/libexec/ipsec/charon" "$SW"/lib/ipsec/*.dylib "$SW"/lib/ipsec/plugins/*.so "$SW"/lib/ipsec/ossl-modules/*.dylib; do
    otool -L "$f" | awk 'NR>1 {print $1}'; done | grep -v -e '^@executable_path/' -e '^/usr/lib/' -e '^/System/' || true)
[ -z "$left" ] || { echo "libraries outside the bundle are still referenced:" >&2; echo "$left" >&2; exit 1; }
# a library built for a newer macOS than the app claims would fail to load there
newer=
for f in "$C/MacOS/fgipsec" "$SW/libexec/ipsec/charon" "$SW"/lib/ipsec/*.dylib "$SW"/lib/ipsec/plugins/*.so "$SW"/lib/ipsec/ossl-modules/*.dylib; do
    min=$(otool -l "$f" | awk '/LC_BUILD_VERSION/{b=1} b && /minos/{print $2; exit}')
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
sign --identifier org.fgipsec.charon "$SW/libexec/ipsec/charon"
sign --identifier "$APP_ID" "$APP"
codesign --verify --strict --deep "$APP"
codesign -dv "$APP" 2>&1 | grep -E "Identifier|TeamIdentifier|flags"

if [ -n "${NOTARY_PROFILE:-}" ]; then
    [ -n "$IDENTITY" ] || { echo "notarization needs IDENTITY" >&2; exit 1; }
    echo "== notarization"
    ZIP="$ROOT/dist/notarize.zip"
    ditto -c -k --keepParent "$APP" "$ZIP"
    xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
    rm -f "$ZIP"
    xcrun stapler staple "$APP"
    spctl --assess --type execute -v "$APP"
    DMG="$ROOT/dist/FG-IPsec-Client-$VERSION.dmg"
    rm -f "$DMG"
    hdiutil create -quiet -volname "$NAME" -srcfolder "$APP" -format UDZO "$DMG"
    sign "$DMG"
    xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG"
    echo "built: $DMG"
fi
echo "built: $APP"
