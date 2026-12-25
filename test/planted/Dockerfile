# A deliberately badly configured server. Every line below is a mistake argza must catch.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server python3 strace sudo >/dev/null
# main file says no, but a cloud-init drop-in (read first) says yes: the real-world trap
RUN sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && \
    printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/50-cloud-init.conf && \
    printf 'PermitRootLogin yes\n' >> /etc/ssh/sshd_config.d/50-cloud-init.conf && \
    chmod 600 /etc/ssh/sshd_config.d/50-cloud-init.conf   # root-only, as on real cloud images
# Docker present with default logging (no daemon.json)
RUN printf '#!/bin/sh\n' > /usr/bin/dockerd && chmod 755 /usr/bin/dockerd
# world-readable .env with a fake AWS key and a password
RUN mkdir -p /var/www/app && \
    printf 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nDB_PASSWORD=hunter2-super-secret\n' > /var/www/app/.env && chmod 644 /var/www/app/.env && \
    printf 'ok\n' > /var/www/app/.env.example && \
    mkdir -p /var/www/AKIAIOSFODNN7EXAMPLE && touch /var/www/AKIAIOSFODNN7EXAMPLE/.env   # secret-looking PATH: tests the redactor on real output
# "Redis" on all interfaces, "Postgres" on localhost only (must NOT be flagged)
ENTRYPOINT ["sh", "-c", "python3 -m http.server 6379 --bind 0.0.0.0 >/dev/null 2>&1 & python3 -m http.server 5432 --bind 127.0.0.1 >/dev/null 2>&1 & sleep 1; exec argza \"$@\"", "--"]
