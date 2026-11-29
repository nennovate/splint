#!/bin/bash
# Takes one backup set: a dump, the host's key and ID, and the key its accounts' keys are sealed
# under, each encrypted to an age key whose private half isn't here. So a copy of this disk, or of
# wherever the sets go, gives none of them away. docs/run-a-host.md#backups says how to set it up.
#
# A set is a folder in /var/backups/splint/sets named for when it was taken, in UTC, and the
# machine that took it, from /etc/machine-id. It's written under a .partial name, renamed once it's
# whole, and never changed after. Sets stay on this machine for three days, and with a destination,
# until it holds them too.
#
# With SPLINT_BACKUP_TO set, such as backup:BUCKET/HOST, every set the destination lacks, or holds
# only part of, is then copied there with rclone, using /etc/splint/backup-rclone.conf. A copy that
# fails fails the run, removes nothing, and the next run tries again. Then this machine's sets there
# that are older than SPLINT_BACKUP_KEEP_SECS (30 days unless set) are removed. A set another machine
# took is never removed, so a new server restored from an old one's set can't remove the old one's.
set -euo pipefail
umask 077
backups=/var/backups/splint
sets=$backups/sets
recipient=/etc/splint/backup-recipient
rclone_conf=/etc/splint/backup-rclone.conf
destination=${SPLINT_BACKUP_TO:-}
keep_secs=${SPLINT_BACKUP_KEEP_SECS:-2592000}
readonly KEEP_HERE_SECS=$((3 * 24 * 3600))
# A day of sets, which stay in each place whatever their age. A clock that jumps ahead for one run
# then costs older sets, and never the last good ones.
readonly KEEP_NEWEST=4

if [ ! -s "$recipient" ]; then
    echo "no key in $recipient to encrypt to, so no backup was taken" >&2
    exit 1
fi
# A shorter keep would copy sets only to remove them again, and 0 would remove them all.
if ! [[ $keep_secs =~ ^[1-9][0-9]{0,11}$ ]] || ((keep_secs < KEEP_HERE_SECS)); then
    echo "SPLINT_BACKUP_KEEP_SECS is seconds, at least the $KEEP_HERE_SECS that sets stay on this server, not $keep_secs, so no backup was taken" >&2
    exit 1
fi
machine=$(head -c 8 /etc/machine-id 2>/dev/null || true)
if ! [[ $machine =~ ^[0-9a-f]{8}$ ]]; then
    echo "/etc/machine-id doesn't name this machine, so no backup was taken" >&2
    exit 1
fi
# A set without one of these couldn't bring the host back whole.
for file in host.key host.key.identity host.key.accounts; do
    if [ ! -r "/var/lib/splint/$file" ]; then
        echo "/var/lib/splint/$file can't be read, so no backup was taken" >&2
        exit 1
    fi
done
now=$(date -u +%s)
taken=$(date -u -d "@$now" +%Y%m%dT%H%M%SZ)-$machine

# A set's name starts with when it was taken, as 20261128T061700Z, so its digits read as one number
# put sets in time order.
older_than() {
    local name=$1 secs=$2
    ((${name:0:8}${name:9:6} < $(date -u -d "@$((now - secs))" +%Y%m%d%H%M%S)))
}

# From names on stdin, the sets older than SECS whose machine matches WHOSE, apart from the newest
# KEEP_NEWEST of those. Anything not named like a set is left alone.
old_sets() {
    local secs=$1 whose=$2 name
    { grep -E "^[0-9]{8}T[0-9]{6}Z-$whose\$" || true; } | sort | head -n -"$KEEP_NEWEST" |
        while IFS= read -r name; do
            if older_than "$name" "$secs"; then
                echo "$name"
            fi
        done
}

# A set that didn't fit would otherwise keep the disk full, and Postgres can't write on a full disk.
# The sweep is for a run killed before it could clean up.
mkdir -p "$sets"
rm -rf "$sets"/*.partial
trap 'rm -rf "$sets/$taken.partial"' EXIT
mkdir "$sets/$taken.partial"
pg_dump --format=plain --no-owner --host=/var/run/postgresql --username=splint splint |
    gzip | age -R "$recipient" -o "$sets/$taken.partial/splint.sql.gz.age"
# The host's ID with its key, which other hosts pin. The ID is public, and kept with the key so a
# restore has both. The key its accounts' keys are sealed under goes too, as without it the dump's
# account keys open for nobody.
for file in host.key host.key.identity host.key.accounts; do
    age -R "$recipient" -o "$sets/$taken.partial/$file.age" "/var/lib/splint/$file"
done
mv -T "$sets/$taken.partial" "$sets/$taken"
echo "took set $taken"

# What earlier releases kept here instead: a plain key from before backups were encrypted, and dumps
# beside key files that each run wrote over. The set just taken holds all of it, and newer.
rm -f "$backups"/host.key "$backups"/host.key*.age "$backups"/splint-*.dump "$backups"/splint-*.sql.gz.age

# This server's sets past three days, apart from the newest 4. With a destination, this waits for a
# copy that put every set there, so one that can't be reached for longer still gets them all after.
prune_here() {
    local folder
    while IFS= read -r folder; do
        rm -rf "${sets:?}/$folder"
    done < <(find "$sets" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | old_sets "$KEEP_HERE_SECS" '[0-9a-f]{8}')
}

if [ -z "$destination" ]; then
    prune_here
    echo "SPLINT_BACKUP_TO isn't set, so nothing left this server"
    exit 0
fi
# The unit gives rclone its time limits, so a destination that stops answering ends the run.
rclone=(rclone --config "$rclone_conf")
# --size-only knows a file is there already by its name and size: a set's files never change, some
# destinations keep a file's time less finely than this disk does, and on some, such as S3, reading
# it takes a request for each file. A file there of another size, as an upload cut off partway
# leaves, is copied again.
if ! "${rclone[@]}" copy --size-only --verbose --stats 0 "$sets" "$destination/sets"; then
    echo "couldn't copy every set to $destination, by what rclone said above. The next run tries again, with every set still on this server" >&2
    exit 1
fi
# The destination holds every set here now, so those past three days can go from here.
prune_here
there=$("${rclone[@]}" lsf --dirs-only --dir-slash=false "$destination/sets")
while IFS= read -r folder; do
    "${rclone[@]}" purge "$destination/sets/$folder"
    echo "removed set $folder from $destination, as it was older than $keep_secs seconds"
done < <(old_sets "$keep_secs" "$machine" <<<"$there")
