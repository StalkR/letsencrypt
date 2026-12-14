# Check every day, renew when at most 1/3 of lifetime remains
0 0 * * * root /bin/bash -c 'if [ -r /etc/default/letsencrypt ]; then . /etc/default/letsencrypt; [ -n "$DOMAINS" ] || exit 0; sleep $((RANDOM \% 3600)); exec /usr/bin/flock -n /var/lock/letsencrypt.lock /usr/bin/letsencrypt -acme_dir "$ACME_DIR" -cert_dir "$CERT_DIR" -domains "$DOMAINS" >> /var/log/letsencrypt.log 2>&1; fi'

# Logrotate once a month, overwrite the old
0 5 1 * * root [ ! -f /var/log/letsencrypt.log ] || mv -f /var/log/letsencrypt.log /var/log/letsencrypt.log.1
