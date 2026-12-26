# A machine with systemd and two users, to test hardened mode (D36).
FROM debian:stable-slim
RUN apt-get update -q \
 && apt-get install -yq --no-install-recommends systemd systemd-sysv dbus fuse3 sudo procps ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 alice && useradd -m -u 1001 bob && chmod 700 /home/alice /home/bob
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
