# Check every day, renew when at most 1/3 of lifetime remains (skipped when systemd is active)
0 0 * * * _letsencrypt [ -d /run/systemd/system ] || /bin/bash -c 'if [ -r /etc/default/letsencrypt ]; then . /etc/default/letsencrypt; [ -n "$DOMAINS" ] || exit 0; sleep $((RANDOM \% 3600)); exec /usr/bin/flock -n /var/lib/letsencrypt/letsencrypt.lock /usr/bin/letsencrypt -acme_dir "$ACME_DIR" -cert_dir "$CERT_DIR" -domains "$DOMAINS" ${ACME_URL:+-acme_url "$ACME_URL"} $EXTRA_ARGS >> /var/log/letsencrypt/letsencrypt.log 2>&1; fi'

# Logrotate once a month, overwrite the old
0 5 1 * * _letsencrypt [ ! -f /var/log/letsencrypt/letsencrypt.log ] || mv -f /var/log/letsencrypt/letsencrypt.log /var/log/letsencrypt/letsencrypt.log.1
