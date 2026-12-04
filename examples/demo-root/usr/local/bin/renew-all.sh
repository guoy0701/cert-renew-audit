#!/bin/sh
# 每 60 天强制续一次
if [ $(( ( $(date +%s) - $(stat -c %Y /etc/ssl/api.pem) ) / 86400 )) -gt 60 ]; then certbot renew --force-renewal; fi
