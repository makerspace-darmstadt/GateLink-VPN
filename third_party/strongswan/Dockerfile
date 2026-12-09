# SPDX-License-Identifier: GPL-2.0-or-later
# The Linux strongSwan build of this client in a container, for tests against a gateway. Not the package build.
# From the repository root: docker build -f third_party/strongswan/Dockerfile -t gatelinkvpn-engine third_party/strongswan
FROM debian:13-slim AS build
ARG STRONGSWAN_VERSION=6.2.0
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl bzip2 pkg-config libssl-dev libgmp-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLO https://download.strongswan.org/strongswan-${STRONGSWAN_VERSION}.tar.bz2 \
 && tar xjf strongswan-${STRONGSWAN_VERSION}.tar.bz2
ARG STRONGSWAN_SHA256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
RUN echo "${STRONGSWAN_SHA256}  strongswan-${STRONGSWAN_VERSION}.tar.bz2" | sha256sum -c -
COPY . /ours
RUN cd strongswan-${STRONGSWAN_VERSION} && sh /ours/build-linux.sh /ours /out

FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 libgmp10 iproute2 iputils-ping procps tcpdump && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ /
