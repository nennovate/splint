#!/bin/bash
# Lists backup sets, and puts one back. Run it as root:
#
#   splint-restore list
#   splint-restore SET /root/backup-identity.txt
#
# list prints the sets on this server, then those at the destination SPLINT_BACKUP_TO names in
# /etc/splint/host.env, newest first, with the size of each one's dump, and marks those this
# machine took. A set that isn't on this server is fetched from the destination. The second
# argument is the age key's private half, copied here for the restore alone.
#
# It replaces the database, so anything accepted since the set was taken is gone. A sending host
# that was told a message landed won't send it again, which is why this is for losing the disk, not
# a crash. docs/run-a-host.md#backups says how to restore onto a new server.
#
# Then it puts back each file the set lists that the files folder lacks, fetched from the destination
# and checked against its hash before it's moved into place. One that's missing there or fails the
# check is passed over, and get_file reads it as gone.
set -euo pipefail
umask 077
readonly USAGE="usage: splint-restore list, or splint-restore SET IDENTITY_FILE"
if [ "$(id -u)" != 0 ]; then
    echo "splint-restore reads the host's settings and stops the host, which needs root: sudo splint-restore $*" >&2
    exit 1
fi
sets=/var/backups/splint/sets
# As systemd reads it for a backup run, which takes off any quotes and trailing spaces.
destination=$(systemd-run --quiet --wait --pipe --collect --property=EnvironmentFile=-/etc/splint/host.env \
    printenv SPLINT_BACKUP_TO || true)
files=$(systemd-run --quiet --wait --pipe --collect --property=EnvironmentFile=-/etc/splint/host.env \
    printenv SPLINT_FILES_DIR || true)
files=${files:-/var/lib/splint/files}
machine=$(head -c 8 /etc/machine-id 2>/dev/null || true)
# As the user backups run as, who can read the config and not write it. As root, rclone saves what it
# works out about an SFTP server into the file, and a file put there anew is one the running host can
# read until it restarts.
rclone=(runuser -u splint -- rclone --config /etc/splint/backup-rclone.conf)

is_set() {
    [[ $1 =~ ^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$ ]]
}

# One line a set, from lines of SIZE NAME: its name, its dump's size, and whether this machine took it.
described() {
    local size name
    while read -r size name; do
        if is_set "$name"; then
            printf '  %s  %6s%s\n' "$name" "$(numfmt --to=iec "$size")" "$([[ $name == *-"$machine" ]] && echo "  taken here")"
        fi
    done | sort -r
}

list_sets() {
    local dump folder there errors status=0
    echo "On this server:"
    for dump in "$sets"/*/splint.sql.gz.age; do
        if [ -f "$dump" ]; then
            folder=${dump%/splint.sql.gz.age}
            echo "$(stat -c %s "$dump") ${folder##*/}"
        fi
    done | described
    if [ -z "$destination" ]; then
        echo "No destination, as SPLINT_BACKUP_TO isn't set in /etc/splint/host.env."
        return
    fi
    echo "At $destination:"
    errors=$(mktemp)
    there=$("${rclone[@]}" lsf --recursive --files-only --format sp --separator ' ' \
        --include '/*/splint.sql.gz.age' "$destination/sets" 2>"$errors") || status=$?
    # rclone says 3 for a folder that isn't there, which is a destination with no sets yet.
    if [ "$status" != 0 ] && [ "$status" != 3 ]; then
        cat "$errors" >&2
        rm -f "$errors"
        exit 1
    fi
    rm -f "$errors"
    while read -r size folder; do
        if [ -n "$folder" ]; then
            echo "$size ${folder%/splint.sql.gz.age}"
        fi
    done <<<"$there" | described
}

if [ "${1:-}" = list ] && [ $# = 1 ]; then
    list_sets
    exit
fi
name=${1:?$USAGE}
identity=${2:?$USAGE}
if ! is_set "$name"; then
    echo "$name isn't the name of a set. splint-restore list shows them." >&2
    exit 1
fi
from_backup=/var/lib/splint/host.key.from-backup
fetched=
stopped=
# The decrypted copies, and a set fetched for this, go whatever happens. A restore that stopped
# partway leaves the host stopped, rather than start it on half a database.
finish() {
    local status=$?
    rm -f "$from_backup" "$from_backup.identity"
    if [ -n "$fetched" ]; then
        rm -rf "$fetched"
    fi
    if [ "$status" != 0 ] && [ -n "$stopped" ]; then
        echo "The restore stopped partway, so splint-host and the backup timer are stopped. Put right what's above, then run this again." >&2
    fi
}
trap finish EXIT
folder=$sets/$name
if [ ! -f "$folder/splint.sql.gz.age" ]; then
    if [ -z "$destination" ]; then
        echo "Set $name isn't on this server, and SPLINT_BACKUP_TO names nowhere to fetch it from." >&2
        exit 1
    fi
    fetched=$(mktemp -d /var/backups/splint/fetched.XXXXXX)
    chown splint:splint "$fetched"
    folder=$fetched
    if ! "${rclone[@]}" copy "$destination/sets/$name" "$folder"; then
        echo "Couldn't fetch set $name from $destination. splint-restore list shows the sets there." >&2
        exit 1
    fi
fi
# Every file, and every one decrypting, before anything is stopped. A set at the destination is only
# as whole as the copy that put it there, and one without its key files would bring back accounts
# whose keys open for nobody.
for file in splint.sql.gz.age host.key.age host.key.identity.age host.key.accounts.age; do
    if [ ! -f "$folder/$file" ]; then
        echo "Set $name has no $file, so it isn't whole, and nothing was changed. splint-restore list shows the other sets." >&2
        exit 1
    fi
done
age -d -i "$identity" "$folder/splint.sql.gz.age" | gzip -t
for file in host.key host.key.identity host.key.accounts; do
    age -d -i "$identity" -o /dev/null "$folder/$file.age"
done
stopped=yes
systemctl stop splint-backup.timer splint-backup.service splint-host
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q -c 'DROP DATABASE IF EXISTS splint' -c 'CREATE DATABASE splint OWNER splint'
age -d -i "$identity" "$folder/splint.sql.gz.age" | gunzip |
    runuser -u splint -- psql --host=/var/run/postgresql --username=splint --dbname=splint \
        -v ON_ERROR_STOP=1 --single-transaction -q >/dev/null
# The host's key and ID go back as a pair, and the host decides: a fresh install's own ID gives way to
# the backup's, and a key and ID newer than the backup's stay.
age -d -i "$identity" "$folder/host.key.age" >"$from_backup"
age -d -i "$identity" "$folder/host.key.identity.age" >"$from_backup.identity"
chown splint:splint "$from_backup" "$from_backup.identity"
/usr/local/bin/splint-hostctl key restore --key "$from_backup" --identity "$from_backup.identity"
# The dump's account keys open only under the key they were sealed under, so the backup's goes in
# place of any other, which is kept beside it.
accounts=/var/lib/splint/host.key.accounts
if [ -f "$accounts" ]; then
    mv "$accounts" "$accounts.replaced"
fi
age -d -i "$identity" "$folder/host.key.accounts.age" >"$accounts"
chown splint:splint "$accounts"
# Before the host starts, so nothing reads a file as gone that's about to come back.
if [ -f "$folder/files.list" ]; then
    mkdir -p "$files/tmp"
    chown splint:splint "$files" "$files/tmp"
    back=0
    missing=0
    while IFS= read -r sha; do
        if ! [[ $sha =~ ^[0-9a-f]{64}$ ]] || [ -f "$files/$sha" ]; then
            continue
        fi
        partial=$files/tmp/restoring-$sha
        if [ -n "$destination" ] &&
            "${rclone[@]}" cat "$destination/files/$sha.age" | age -d -i "$identity" >"$partial" 2>/dev/null &&
            [ "$(sha256sum "$partial" | cut -d ' ' -f 1)" = "$sha" ]; then
            chown splint:splint "$partial"
            mv "$partial" "$files/$sha"
            back=$((back + 1))
        else
            rm -f "$partial"
            missing=$((missing + 1))
        fi
    done <"$folder/files.list"
    echo "Put back $back files. $missing more the set lists couldn't be, and read as gone."
fi
systemctl start splint-host
# The timer the installer turned on, which a restore that stopped partway may have left stopped.
if systemctl is-enabled --quiet splint-backup.timer; then
    systemctl start splint-backup.timer
fi
stopped=
echo "Set $name is back."
