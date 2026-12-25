# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-playbook-webserver
FAMILY=E
SETUP='useradd -m -s /bin/bash gwldeploy && usermod -aG docker gwldeploy
apt-get install -y -qq nginx >/dev/null 2>&1 && printf '"'"'server { listen 8088; }\n'"'"' > /etc/nginx/conf.d/gwl.conf && systemctl reload nginx
echo '"'"'15 2 * * * root /usr/bin/find /var/www -name "*.tmp" -delete'"'"' > /etc/cron.d/gwl-cleanup
mkdir -p /etc/gwlconf && for i in $(seq 1 20); do echo x > /etc/gwlconf/site$i; done'
EXPECT='new USR-0003 subject=^gwldeploy$ within 60
new DOCK-0002 within 60
max 3 *'
CLEANUP='userdel -rf gwldeploy 2>/dev/null; apt-get purge -y -qq nginx nginx-common >/dev/null 2>&1; apt-get autoremove -y -qq >/dev/null 2>&1; rm -rf /etc/cron.d/gwl-cleanup /etc/gwlconf /etc/nginx'
EXPECT_OFF='resolved DOCK-0002 within 30
none 15'
NOTE='one '"'"'playbook'"'"' run: deploy user in docker group, nginx on 8088, a cron job, 20 config files'
