# One image for the three containers of the lab (compose.yaml).
FROM debian:stable-slim
RUN apt-get update -q \
 && apt-get install -yq --no-install-recommends python3 fuse3 curl procps git xxd \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 dev
# The build context is a temporary directory made by scripts/test-lab.sh.
COPY --chown=root:root --chmod=755 leurre /usr/local/bin/leurre
COPY --chown=root:root lab /lab
USER dev
