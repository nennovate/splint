#!/bin/sh
# Writes the proxy's settings for a host to stdout, from the Caddyfile beside this:
#
#   deploy/caddyfile.sh DOMAIN [PEOPLE_SITE]
#
# install.sh runs it, deploy/compose.yml runs it in Caddy's container each time that starts, and
# sim/host_limits.py runs it the same way to check what a server would get. It's plain sh, as Caddy's
# container has no bash. PEOPLE_SITE is where a person who opens the host in a browser is sent. With
# none, the lines that send them are left out, and a browser gets the host's own note like everything
# else. With SPLINT_SCHEME=http, as deploy/compose.local.yml sets for a host tried out on this
# machine, the proxy serves plain http, and only for a name on this machine, such as 127.0.0.1:7480.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
domain=${1:?no host name: caddyfile.sh DOMAIN [PEOPLE_SITE], or SPLINT_DOMAIN in deploy/.env under docker compose}
site=${2:-}

# Whether the whole of $1, on one line, matches the pattern $2.
is_one_line_of() {
    [ "$(printf '%s\n' "$1" | wc -l)" -eq 1 ] && printf '%s\n' "$1" | grep -Eqx "$2"
}

# Each goes into the proxy's settings as written, so it can only be a plain name or address. Anything
# else, such as a space or a brace, could add settings of its own.
case ${SPLINT_SCHEME:-https} in
https)
    if ! is_one_line_of "$domain" '[A-Za-z0-9.-]*(:[0-9]+)?'; then
        echo "The host's name is a plain name, such as host.example.com, not: $domain" >&2
        exit 1
    fi
    address=$domain
    ;;
http)
    if ! is_one_line_of "$domain" '(127\.0\.0\.1|localhost):[0-9]+'; then
        echo "Plain http is for a host on this machine alone, such as 127.0.0.1:7480, not: $domain" >&2
        exit 1
    fi
    address=http://$domain
    ;;
*)
    echo "SPLINT_SCHEME is https or http" >&2
    exit 1
    ;;
esac
if [ -z "$site" ]; then
    sed -e "s|@DOMAIN@|$address|g" -e '/# people-site: start/,/# people-site: end/d' "$here/Caddyfile"
    exit
fi
if ! is_one_line_of "$site" 'https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/-]*)?'; then
    echo "SPLINT_PEOPLE_SITE is a plain https address, such as https://example.com, not: $site" >&2
    exit 1
fi
sed -e "s|@DOMAIN@|$address|g" -e "s|@PEOPLE_SITE@|$site|g" \
    -e '/# people-site: start/d' -e '/# people-site: end/d' "$here/Caddyfile"
