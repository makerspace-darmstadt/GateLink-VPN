# SPDX-License-Identifier: GPL-2.0-or-later
# The Windows (x64) strongSwan of this client: cross-built with llvm-mingw, with userspace ESP on Wintun.
# From the repository root:
#
#     docker build -f third_party/strongswan/windows/Dockerfile --target pkg -o target/strongswan-windows third_party/strongswan
#
# Result: charon-svc.exe and its DLLs (strongSwan's, OpenSSL's libcrypto), and their licences. wintun.dll is not
# in here.
# a dated release and its digest; keep in step with packaging/windows/Dockerfile.build
FROM mstorsjo/llvm-mingw:20261202@sha256:069f854f06ad67c965ae0760a3f183787572bf8c4e177d33ca413bbf36779475 AS openssl
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ARG HOST=x86_64-w64-mingw32
WORKDIR /src
RUN curl -fsSLO https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf openssl-${OPENSSL_VERSION}.tar.gz
# no command line tool, no engines; C:\ProgramData\gatelinkvpn\ssl is where OpenSSL would look for openssl.cnf: the
# installer creates the parent directory for administrators only, and nothing is put there
RUN cd openssl-${OPENSSL_VERSION} \
 && ./Configure mingw64 --cross-compile-prefix=${HOST}- --prefix=/opt/win --libdir=lib \
      '--openssldir=C:\ProgramData\gatelinkvpn\ssl' shared no-tests no-apps no-docs no-engine >/dev/null \
 && make -j"$(nproc)" >/dev/null && make install_sw >/dev/null && ls /opt/win/bin /opt/win/lib

FROM openssl AS strongswan
ARG STRONGSWAN_VERSION=6.2.0
ARG STRONGSWAN_SHA256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
RUN curl -fsSLO https://download.strongswan.org/strongswan-${STRONGSWAN_VERSION}.tar.bz2 \
 && echo "${STRONGSWAN_SHA256}  strongswan-${STRONGSWAN_VERSION}.tar.bz2" | sha256sum -c - \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends bzip2 patch python3-minimal >/dev/null \
 && tar xjf strongswan-${STRONGSWAN_VERSION}.tar.bz2
WORKDIR /src/strongswan-${STRONGSWAN_VERSION}
COPY patches/ /ours/patches/
COPY windows/ /ours/windows/
COPY plugins/ /ours/plugins/
RUN for p in /ours/patches/*.patch; do echo "applying $(basename $p)"; patch -p1 --forward < "$p" || exit 1; done \
 && cp /ours/windows/dlfcn.h /opt/win/include/ \
 && cp /ours/windows/tun_device_wintun.c src/libstrongswan/networking/ \
 && python3 /ours/windows/apply.py
# monolithic: plugins as separate DLLs fail at link with this toolchain. No `random` plugin (it reads
# /dev/urandom): OpenSSL supplies the random numbers. MD4 and DES (EAP-MSCHAPv2) come from
# strongSwan's own plugins: OpenSSL keeps them in its legacy module, one file more to ship.
RUN ./configure --host=${HOST} --prefix=/opt/sw \
      --with-swanctldir=swanctl --with-strongswan-conf=strongswan.conf \
      --disable-defaults --enable-static=no --enable-monolithic --enable-svc --enable-ikev2 --enable-vici \
      --enable-nonce --enable-openssl --enable-md4 --enable-des --enable-ml --enable-kdf \
      --enable-kernel-iph --enable-kernel-libipsec --enable-socket-win \
      --enable-eap-identity --enable-eap-mschapv2 --enable-eap-gtc --enable-eap-md5 \
      --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-x509 --enable-pubkey \
      --enable-constraints --enable-revocation \
      CFLAGS="-O2 -I/opt/win/include -Wno-error" LDFLAGS="-L/opt/win/lib" LIBS="-liphlpapi -lws2_32" >/tmp/configure.log 2>&1 \
      || (tail -20 /tmp/configure.log; false)
RUN (make -j"$(nproc)" LDFLAGS="-L/opt/win/lib -no-undefined" >/tmp/make.log 2>&1 \
      || (grep -E " error: |undefined symbol" /tmp/make.log | cut -c1-220 | head -30; false))
# Our plugins. The monolithic build cannot load plugins from files, so they become part of libcharon: compiled
# here with warnings as errors, then libcharon is linked again with them. The plugin loader finds them by name.
RUN F="-O2 -Wall -Wextra -Wno-unused-parameter -Werror -include config.h -I. -Isrc/libstrongswan -Isrc/libcharon -I/opt/win/include" \
 && LT="/bin/bash ./libtool --tag=CC --mode=compile ${HOST}-gcc" \
 && $LT $F -c /ours/plugins/fgattr/fgattr.c -o src/libcharon/fgattr.lo >/dev/null \
 && $LT $F -c /ours/plugins/socket-tcpencap/socket_tcpencap.c -o src/libcharon/socket_tcpencap.lo >/dev/null \
 && rm src/libcharon/libcharon.la \
 && (make -C src/libcharon libcharon.la LDFLAGS="-L/opt/win/lib -no-undefined" LIBS="-liphlpapi -lws2_32 fgattr.lo socket_tcpencap.lo" >/tmp/relink.log 2>&1 \
      || (tail -30 /tmp/relink.log | cut -c1-300; false)) \
 && make >/tmp/make2.log 2>&1 \
 && ${HOST}-nm src/libcharon/.libs/libcharon-0.dll | grep -E "fgattr_plugin_create|socket_tcpencap_plugin_create"
RUN mkdir -p /pkg && cp src/charon-svc/.libs/charon-svc.exe src/libstrongswan/.libs/libstrongswan-0.dll \
      src/libcharon/.libs/libcharon-0.dll src/libipsec/.libs/libipsec-0.dll src/libcharon/plugins/vici/.libs/libvici-0.dll \
      /opt/win/bin/libcrypto-3-x64.dll /pkg/ \
 && mkdir /pkg/licenses && cp COPYING /pkg/licenses/strongswan-COPYING.txt && cp LICENSE /pkg/licenses/strongswan-LICENSE.txt \
 && cp /src/openssl-*/LICENSE.txt /pkg/licenses/openssl-LICENSE.txt \
 && for f in /pkg/*; do echo "$(basename $f): $(llvm-objdump -p $f | grep "DLL Name" | sed "s/.*: //" | tr "\n" " ")"; done

FROM scratch AS pkg
COPY --from=strongswan /pkg/ /
