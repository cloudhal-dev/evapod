# The programs of a release for Linux, unchanged, on Debian's C library: no shell, no package manager, no OpenSSL.
# release/container.sh builds it; docs/container.md says how to run it.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS cc
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
# The one library that evapod needs besides. The other lines tell scanners and lawyers about it.
COPY --from=cc /usr/lib/*-linux-gnu/libgcc_s.so.1 /usr/lib/
COPY --from=cc /var/lib/dpkg/status.d/libgcc-s1 /var/lib/dpkg/status.d/gcc-14-base /var/lib/dpkg/status.d/
COPY --from=cc /usr/share/doc/gcc-14-base /usr/share/doc/gcc-14-base
ARG TARGETARCH VERSION COMMIT
LABEL org.opencontainers.image.title="evapod" \
      org.opencontainers.image.description="Your own web server on a public host name, without opening a port" \
      org.opencontainers.image.source="https://github.com/cloudhal-dev/evapod" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$COMMIT"
COPY $TARGETARCH/evapod /usr/local/bin/evapod
COPY $TARGETARCH/LICENSE $TARGETARCH/THIRD-PARTY-LICENSES /usr/share/doc/evapod/
# A new volume takes over who owns this folder.
COPY --chown=65532:65532 --chmod=700 data /var/lib/evapod
ENV NO_COLOR=1
WORKDIR /var/lib/evapod
ENTRYPOINT ["/usr/local/bin/evapod"]
