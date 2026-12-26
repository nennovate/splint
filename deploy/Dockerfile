# A host and nothing else: no shell, no other programs, and not root. deploy/build.sh makes the program.
#
#   docker build -f deploy/Dockerfile -t splint-host dist
FROM caddy:2.11.9@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS web

FROM scratch
ARG TARGETARCH
# For calling sign-in providers. They come from the web server's image, which a host runs beside anyway.
COPY --from=web /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY splint-host-linux-${TARGETARCH} /splint-host
USER 65532:65532
WORKDIR /data
ENV SPLINT_DATA=/data SPLINT_LISTEN=0.0.0.0:7700
ENTRYPOINT ["/splint-host"]
