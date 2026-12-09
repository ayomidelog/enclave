# Enclave daemon image. The binary is built by CI and copied in; the image
# only adds the host tools the daemon shells out to. Running workspaces needs
# host namespaces, so run the container privileged:
#
#   docker run --privileged -v enclave-state:/var/lib/enclave \
#     ghcr.io/ayomidelog/enclave daemon run --state-dir /var/lib/enclave
FROM debian:12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        util-linux iproute2 iptables e2fsprogs ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY enclave /usr/local/bin/enclave
COPY enclave-netd /usr/local/bin/enclave-netd

ENTRYPOINT ["/usr/local/bin/enclave"]
CMD ["daemon", "run", "--state-dir", "/var/lib/enclave"]
