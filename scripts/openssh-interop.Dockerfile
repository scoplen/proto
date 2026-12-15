# SPDX-License-Identifier: Apache-2.0
# Keep the daemon independent of Alpine's rolling OpenSSH package revisions.
FROM alpine:3.23@sha256:fd791d74b68913cbb027c6546007b3f0d3bc45125f797758156952bc2d6daf40
RUN apk add --no-cache build-base openssl-dev zlib-dev linux-headers && \
    id sshd && mkdir -p /var/empty /etc/ssh

ARG OPENSSH_VERSION
# SHA-256 from https://www.openssh.com/txt/release-<version> (decoded to hex).
RUN set -eu; \
    case "$OPENSSH_VERSION" in \
        9.9p2)  sha=91aadb603e08cc285eddf965e1199d02585fa94d994d6cae5b41e1721e215673 ;; \
        10.6p2) sha=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b ;; \
        *) exit 1 ;; \
    esac; \
    wget -qO /tmp/source.tgz "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$OPENSSH_VERSION.tar.gz"; \
    printf '%s  /tmp/source.tgz\n' "$sha" | sha256sum -c -; \
    tar -C /tmp -xzf /tmp/source.tgz; \
    cd "/tmp/openssh-$OPENSSH_VERSION"; \
    ./configure --quiet --prefix=/usr --sysconfdir=/etc/ssh --with-privsep-path=/var/empty; \
    make -s -j2; \
    make -s install-nokeys; \
    /usr/sbin/sshd -V
