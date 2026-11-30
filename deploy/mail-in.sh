#!/bin/bash
# Hands one email, read on stdin, to a Splint host, as a mail server runs it for mail to the host's
# mail domain:
#
#   mail-in.sh URL SECRET_FILE < email
#
# URL is the host's /v1/mail/in, such as https://splint.example/v1/mail/in, and SECRET_FILE holds the
# inbound secret, readable by the user the mail server runs this as. It exits 0 once the host has the
# email, and 75 on anything else, which a mail server reads as "try again later", so it keeps the
# email. The secret goes to curl in a config it reads, never on a command line others can see.
set -uo pipefail

url=${1:?usage: mail-in.sh URL SECRET_FILE}
secret=$(tr -d '\r\n' <"${2:?usage: mail-in.sh URL SECRET_FILE}") || exit 75
status=$(curl --silent --show-error --max-time 120 --output /dev/null --write-out '%{http_code}' \
    --config <(printf 'user = "mail:%s"\n' "$secret") \
    --header 'Content-Type: message/rfc822' --data-binary @- "$url") || exit 75
case $status in
2??) exit 0 ;;
*) echo "the host answered $status, so the email is kept to try again" >&2 && exit 75 ;;
esac
