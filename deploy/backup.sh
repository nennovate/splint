#!/bin/bash
# Takes one backup set: a dump, the host's key and ID, and the key its accounts' keys are sealed
# under, each encrypted to an age key whose private half isn't here. So a copy of this disk, or of
# wherever the sets go, gives none of them away. docs/run-a-host.md#backups says how to set it up.
#
# A set is a folder in /var/backups/splint/sets named for when it was taken, in UTC, and the
# machine that took it, from /etc/machine-id. It's written under a .partial name, renamed once it's
# whole, and never changed after. Sets stay on this machine for three days.
#
# With SPLINT_BACKUP_TO set, such as backup:BUCKET/HOST, every set the destination lacks is then
# copied there with rclone, using /etc/splint/backup-rclone.conf. A copy that fails fails the run,
# and the next run copies what this one missed. Then this machine's sets there that are older than
# SPLINT_BACKUP_KEEP_SECS (30 days unless set) are removed. A set another machine took is never
# removed, so a new server restored from an old one's set can't remove the old one's.
set -euo pipefail
umask 077
backups=/var/backups/splint
sets=$backups/sets
recipient=/etc/splint/backup-recipient
rclone_conf=/etc/splint/backup-rclone.conf
destination=${SPLINT_BACKUP_TO:-}
keep_secs=${SPLINT_BACKUP_KEEP_SECS:-2592000}
readonly KEEP_HERE_SECS=$((3 * 24 * 3600))

if [ ! -s "$recipient" ]; then
    echo "no key in $recipient to encrypt to, so no backup was taken" >&2
    exit 1
fi
if ! [[ $keep_secs =~ ^[0-9]+$ ]]; then
    echo "SPLINT_BACKUP_KEEP_SECS is a number of seconds, not $keep_secs, so no backup was taken" >&2
    exit 1
fi
machine=$(head -c 8 /etc/machine-id 2>/dev/null || true)
if ! [[ $machine =~ ^[0-9a-f]{8}$ ]]; then
    echo "/etc/machine-id doesn't name this machine, so no backup was taken" >&2
    exit 1
fi
now=$(date -u +%s)
taken=$(date -u -d "@$now" +%Y%m%dT%H%M%SZ)-$machine

# A set's name starts with when it was taken, as 20261128T061700Z, so its digits read as one number
# put sets in time order. Anything not named that way is left alone.
older_than() {
    local name=$1 secs=$2
    [[ $name =~ ^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$ ]] || return 1
    ((${name:0:8}${name:9:6} < $(date -u -d "@$((now - secs))" +%Y%m%d%H%M%S)))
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
    if [ -r "/var/lib/splint/$file" ]; then
        age -R "$recipient" -o "$sets/$taken.partial/$file.age" "/var/lib/splint/$file"
    fi
done
mv -T "$sets/$taken.partial" "$sets/$taken"
echo "took set $taken"

# What earlier releases kept here instead: a plain key from before backups were encrypted, and dumps
# beside key files that each run wrote over. The set just taken holds all of it, and newer.
rm -f "$backups"/host.key "$backups"/host.key*.age "$backups"/splint-*.dump "$backups"/splint-*.sql.gz.age
for folder in "$sets"/*/; do
    folder=${folder%/}
    if older_than "${folder##*/}" "$KEEP_HERE_SECS"; then
        rm -rf "$folder"
    fi
done

if [ -z "$destination" ]; then
    echo "SPLINT_BACKUP_TO isn't set, so nothing left this server"
    exit 0
fi
rclone=(rclone --config "$rclone_conf")
# --immutable copies only what the destination lacks, and fails rather than change a file there.
# --size-only knows a file is there already by its name and size alone: a set's files never change,
# some destinations keep a file's time less finely than this disk does, and on some, such as S3,
# reading it takes a request for each file. A file cut short still differs, and fails the run.
# --max-age leaves out sets the destination would only remove again, when SPLINT_BACKUP_KEEP_SECS
# is under the three days they stay here.
if ! "${rclone[@]}" copy --immutable --size-only --max-age "${keep_secs}s" --verbose --stats 0 \
    "$sets" "$destination/sets"; then
    echo "couldn't copy every set to $destination, so the next run copies what this one missed" >&2
    exit 1
fi
there=$("${rclone[@]}" lsf --dirs-only "$destination/sets")
while IFS= read -r folder; do
    folder=${folder%/}
    if [ "$folder" != "$taken" ] && [[ $folder == *-"$machine" ]] && older_than "$folder" "$keep_secs"; then
        "${rclone[@]}" purge "$destination/sets/$folder"
        echo "removed set $folder from $destination, as it was older than $keep_secs seconds"
    fi
done <<<"$there"
