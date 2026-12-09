#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Kernel tests (the #[ignore]d netlink:: and tunnel:: tests in gatelinkvpn-platform-linux): each one runs in its own
# throwaway network namespace as an unprivileged user (`unshare -rn` gives CAP_NET_ADMIN inside the namespace only).
# Needs unprivileged user namespaces and the kernel's xfrm interface support.
set -e
P="-p gatelinkvpn-platform-linux"
cargo test $P --no-run -q
for t in $(cargo test $P -q -- --ignored --list --format=terse 2>/dev/null | sed -n 's/^\(\(netlink\|tunnel\)::[^:]*::[^:]*\): test$/\1/p'); do
    unshare -rn sh -c 'ip link set lo up && exec cargo test '"$P"' -q -- --ignored --exact "$0"' "$t"
done
