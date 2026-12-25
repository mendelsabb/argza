# RHEL-family server: sshd_config is root-only (0600) here, so an unprivileged scan must say
# "couldn't check" for SSH, never guess.
FROM rockylinux:9
RUN dnf -y -q install openssh-server python3 >/dev/null && dnf clean all >/dev/null && \
    printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/50-cloud-init.conf && chmod 600 /etc/ssh/sshd_config.d/50-cloud-init.conf && \
    printf '#!/bin/sh\n' > /usr/bin/dockerd && chmod 755 /usr/bin/dockerd && \
    mkdir -p /srv/app && printf 'DB_PASSWORD=hunter2-super-secret\n' > /srv/app/.env && chmod 644 /srv/app/.env
ENTRYPOINT ["sh", "-c", "python3 -m http.server 27017 --bind :: >/dev/null 2>&1 & sleep 1; exec argza \"$@\"", "--"]
