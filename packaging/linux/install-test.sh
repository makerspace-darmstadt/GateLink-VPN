#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install the package from dist/ in a fresh distro container and check what a user would hit first: dependencies
# resolve, every shipped binary finds its libraries, the app and the bundled charon start, the polkit action exists.
# Run as root inside the container, from the repository root:
#
#     docker run --rm --cap-add NET_ADMIN --device /dev/net/tun -v "$PWD:/src:ro" -w /src debian:13-slim sh packaging/linux/install-test.sh
#
# The TUN device and NET_ADMIN are for charon's userspace ESP plugin (TCP transport), which opens one when it loads.
set -eu
. /etc/os-release
echo "== $PRETTY_NAME"
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ./dist/gatelinkvpn_*_"$(dpkg --print-architecture)".deb >/dev/null
    dpkg -s gatelinkvpn | grep -E '^(Package|Version|Status):'
elif command -v pacman >/dev/null; then
    # where the container emulates the processor pacman's download sandbox does not start
    sandbox=${PACMAN_DISABLE_SANDBOX:+--disable-sandbox}
    # shellcheck disable=SC2086
    pacman $sandbox -Syu --noconfirm >/dev/null
    # shellcheck disable=SC2086
    pacman $sandbox -U --noconfirm ./dist/gatelinkvpn-*-"$(uname -m)".pkg.tar.zst >/dev/null
    pacman -Q gatelinkvpn
else
    dnf install -y -q --setopt=install_weak_deps=False ./dist/gatelinkvpn-*."$(uname -m)".rpm >/dev/null
    rpm -q gatelinkvpn
fi

fail=0
for f in /usr/bin/gatelinkvpn /usr/lib/gatelinkvpn/charon /usr/lib/gatelinkvpn/lib/* /usr/lib/gatelinkvpn/plugins/*; do
    if ldd "$f" 2>&1 | grep -q "not found"; then
        echo "MISSING LIBRARY for $f:"
        ldd "$f" | grep "not found"
        fail=1
    fi
done
echo "files: $(find /usr/lib/gatelinkvpn -type f | wc -l) under /usr/lib/gatelinkvpn, $(du -sh /usr/lib/gatelinkvpn | cut -f1)"

echo "app: $(gatelinkvpn --version)"

# charon loads every plugin the helper asks for: start it with the helper's plugin list and read its own log
conf=$(mktemp)
cat > "$conf" <<'EOF'
charon {
    load = random nonce openssl ml kdf pem pkcs1 pkcs8 x509 pubkey constraints kernel-libipsec kernel-netlink socket-default socket-tcpencap vici eap-identity eap-mschapv2 eap-gtc eap-md5 resolve fgattr
    filelog {
        stderr {
            default = 1
        }
    }
}
EOF
# charon's control socket lives in the helper's run directory
mkdir -p /run/gatelinkvpn
STRONGSWAN_CONF=$conf /usr/lib/gatelinkvpn/charon --version
log=$(STRONGSWAN_CONF=$conf timeout 5 /usr/lib/gatelinkvpn/charon 2>&1 || true)
echo "$log" | grep "loaded plugins" || { echo "charon did not report its plugins:"; echo "$log" | tail -5; fail=1; }
if echo "$log" | grep "failed to load"; then
    fail=1
fi
for p in ml kernel-libipsec socket-tcpencap vici fgattr eap-mschapv2 constraints; do
    echo "$log" | grep "loaded plugins" | grep -qw "$p" || { echo "plugin $p not loaded"; fail=1; }
done

grep -q 'de.makerspace-darmstadt.gatelinkvpn.helper' /usr/share/polkit-1/actions/de.makerspace-darmstadt.gatelinkvpn.helper.policy
command -v pkexec >/dev/null || { echo "pkexec is not installed"; fail=1; }
command -v ip >/dev/null || { echo "ip is not installed"; fail=1; }
[ -f /usr/share/applications/gatelinkvpn.desktop ] || { echo "no desktop file"; fail=1; }

[ "$fail" = 0 ] && echo "RESULT $ID $VERSION_ID: ok" || { echo "RESULT $ID $VERSION_ID: FAILED"; exit 1; }
