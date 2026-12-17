#!/usr/bin/env bash
# Refuses a release file that names the machine or the person that built it.
#
#   plugins/blackbox/helper/release-check-private.sh FILE [FILE…]
#
# A compiled program carries the source paths of its panic messages, so a build in a home folder puts
# the account's name into a file everyone downloads. Both release builds rename those paths
# (--remap-path-prefix); this is the check that it worked, run on every file before it is handed over.
# Exit 0: none of them names anything. Exit 1: a file does; what was found is said without the name.
#
# Refused: a path inside a home folder (/Users/<name>/…, /home/<name>/…, C:\Users\<name>\…, /root/…) or a
# per-user temporary folder (/var/folders/…); and, as whole words, this machine's account name, the
# account's full name, and the machine's names. Names shorter than four letters, and root, are not looked
# for as words (they are in every program); the paths still are.

set -euo pipefail
[ $# -gt 0 ] || { sed -n '4p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2; exit 2; }

# A path with a folder below the home: a bare "/Users/" or "/home/" is the helper's own text.
HOME_PATHS='(/Users/|/home/|[A-Za-z]:\\Users\\)[A-Za-z0-9._-]+[/\\][A-Za-z0-9._-]|/root/[A-Za-z0-9._-]|/var/folders/[A-Za-z0-9._+-]'
# Shared folders that name nobody.
NOBODYS='^(/Users/Shared/|/home/linuxbrew/)'

# One "<kind><tab><name>" line per name this machine and account have.
own_names() {
    printf "the account's name\t%s\n" "$(id -un 2>/dev/null || true)"
    printf "the account's full name\t%s\n" "$(id -F 2>/dev/null || getent passwd "$(id -u)" 2>/dev/null | cut -d: -f5 | cut -d, -f1 || true)"
    printf "the machine's name\t%s\n" "$(hostname 2>/dev/null | cut -d. -f1 || true)"
    if command -v scutil >/dev/null 2>&1; then
        printf "the machine's name\t%s\n" "$(scutil --get ComputerName 2>/dev/null || true)"
        printf "the machine's name\t%s\n" "$(scutil --get LocalHostName 2>/dev/null || true)"
    fi
}

bad=0
for file in "$@"; do
    [ -f "$file" ] && [ -s "$file" ] || { printf 'release-check-private: no file to check at %s\n' "$file" >&2; exit 2; }
    paths="$(LC_ALL=C grep -aoE "$HOME_PATHS" "$file" | LC_ALL=C grep -avcE "$NOBODYS" || true)"
    if [ "${paths:-0}" -gt 0 ]; then
        printf 'release-check-private: %s holds %s path(s) inside a home or per-user folder.\n' "$(basename "$file")" "$paths" >&2
        bad=1
    fi
    while IFS="$(printf '\t')" read -r kind name; do
        [ "${#name}" -ge 4 ] && [ "$name" != root ] || continue
        if LC_ALL=C grep -aiqwF -- "$name" "$file"; then
            printf 'release-check-private: %s holds %s.\n' "$(basename "$file")" "$kind" >&2
            bad=1
        fi
    done < <(own_names)
done
exit "$bad"
