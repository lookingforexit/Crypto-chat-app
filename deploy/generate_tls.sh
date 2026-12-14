#!/bin/sh
set -eu

if [ -f /tls/server.crt ] && [ -f /tls/server.key ]; then
    exit 0
fi

apk add --no-cache openssl
umask 077
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /tls/server.key -out /tls/server.crt \
    -days 365 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
chmod 755 /tls
chmod 644 /tls/server.crt
chown "${TLS_UID:-1000}:${TLS_GID:-1000}" /tls /tls/server.key /tls/server.crt
