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
#
# Each set also lists the files the host held when it was taken, by hash, in files.list, which stays
# plain text so pruning can read every machine's lists. A file's bytes never change, so with a
# destination each one goes there once, encrypted on its own to files/<sha256>.age, before the set
# that names it. Once old sets are pruned there, a file no remaining set lists goes too. With no
# destination, files aren't copied, as a second copy on the same disk adds nothing.
set -euo pipefail
umask 077
backups=/var/backups/splint
sets=$backups/sets
recipient=/etc/splint/backup-recipient
rclone_conf=/etc/splint/backup-rclone.conf
destination=${SPLINT_BACKUP_TO:-}
files=${SPLINT_FILES_DIR:-/var/lib/splint/files}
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
# Listed after the dump, so each file the dump says is stored is listed, unless it went meanwhile.
if [ -d "$files" ]; then
    find "$files" -maxdepth 1 -type f -regextype posix-extended -regex '.*/[0-9a-f]{64}' -printf '%f\n' |
        sort >"$sets/$taken.partial/files.list"
else
    : >"$sets/$taken.partial/files.list"
fi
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
# The names in a folder at the destination, one a line, or none for a folder that isn't there yet,
# which rclone answers with 3.
listed_there() {
    local status=0 names
    names=$("${rclone[@]}" lsf --files-only "$1") || status=$?
    if [ "$status" != 0 ] && [ "$status" != 3 ]; then
        return 1
    fi
    printf '%s\n' "$names" | sed -n 's/\.age$//p' | sort -u
}
# Each file a set here lists that the destination lacks, encrypted on its own and copied there whole,
# before the sets that name it. It's encrypted here first, rather than streamed, so a run cut off
# partway never leaves part of one there under its full name. One gone from this server since its set
# was taken is passed over.
if ! files_there=$(listed_there "$destination/files"); then
    echo "couldn't list the files at $destination, so nothing was copied. The next run tries again" >&2
    exit 1
fi
sealed=$backups/file.age.partial
trap 'rm -rf "$sets/$taken.partial" "$sealed"' EXIT
while IFS= read -r sha; do
    if [ -f "$files/$sha" ]; then
        age -R "$recipient" -o "$sealed" "$files/$sha"
        "${rclone[@]}" copyto "$sealed" "$destination/files/$sha.age"
        rm -f "$sealed"
    fi
done < <(comm -23 <(cat "$sets"/*/files.list 2>/dev/null | sort -u) <(printf '%s\n' "$files_there"))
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

# Files no set at the destination lists any more, from any machine, go too. If the lists don't name
# every file this run's set does, they weren't all read, and nothing is removed.
named=$("${rclone[@]}" cat --include '/*/files.list' "$destination/sets" | sort -u)
if [ -n "$(comm -23 "$sets/$taken/files.list" <(printf '%s\n' "$named"))" ]; then
    echo "the file lists at $destination didn't all read, so no file was removed there" >&2
    exit 0
fi
files_there=$(listed_there "$destination/files")
while IFS= read -r sha; do
    if [ -n "$sha" ]; then
        "${rclone[@]}" deletefile "$destination/files/$sha.age"
    fi
done < <(comm -23 <(printf '%s\n' "$files_there") <(printf '%s\n' "$named"))
