#!/usr/bin/env bash
# Refuses a release file that names the machine or the person that built it.
#
#   plugins/blackbox/helper/release-check-private.sh [--published-name NAME] FILE [FILE…]
#
# A compiled program carries the source paths of its panic messages, so a build in a home folder puts
# the account's name into a file everyone downloads. Both release builds rename those paths
# (--remap-path-prefix); this is the check that it worked, run on every file exactly as it is released.
# Exit 0: none of them names anything. Exit 1: a file does; what was found is said without the name.
# Exit 2: a file could not be read whole, which is never "names nobody".
#
# Refused, in one-byte and in two-byte (UTF-16) text: a path inside a home folder (/Users/<name>/…,
# /home/<name>/…, C:\Users\<name>\…, /root/…), on a named disk (/Volumes/<name>/…) or in a per-user
# temporary folder (/var/folders/…); and this machine's account name, the account's full name and the
# machine's names, wherever no letter or digit touches them. Names shorter than four letters, and root, are
# not looked for that way (they are in every program); the paths still are.
# --published-name: a text that is published on purpose (the signing certificate's name); a name that is
# part of it is let through, a path never is.

set -euo pipefail
usage() { sed -n '4p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2; exit 2; }
published=""
if [ "${1:-}" = --published-name ]; then [ $# -ge 2 ] || usage; published="$2"; shift 2; fi
[ $# -gt 0 ] || usage
export LC_ALL=C   # bytes: a name may hold any letter, and the files are programs

# A path with something below the named folder. A bare "/Users/", a pattern or a placeholder
# (/Users/*/…, /Users/<name>/…) is the helper's own text. So is a slot in one of Rust's format texts, which
# it writes as a byte that no UTF-8 text holds (0xC0: "/Users/", 0xC0, …, "/.ssh/").
NO_TEXT=$'\xc0\xc1\xf5-\xff'
NAMED='[^][/[:space:][:cntrl:]*<>{}"$%|()'"'"'\\'"$NO_TEXT"'][^/[:cntrl:]*<>{}"|\\'"$NO_TEXT"']{0,60}'
HOME_PATHS="(/Users/|/home/|/Volumes/)$NAMED/[^/[:space:][:cntrl:]]|[A-Za-z]:\\\\Users\\\\$NAMED\\\\[^[:space:][:cntrl:]]|/root/[A-Za-z0-9._-]|/var/folders/[A-Za-z0-9._+-]"
# Shared folders that name nobody; and a system folder right after a home root, which is a program's own text:
# its strings lie side by side with no separator, so "/home" then "/usr/libexec/sshd-session" reads as a path
# into a home folder called "usr" (the first real Linux build). An account with such a name is not looked for.
SYSTEM_TOPS='(usr|bin|sbin|lib|lib32|lib64|libexec|etc|var|opt|proc|sys|dev|run|tmp|srv|mnt|media|snap|boot|nix|System|Library|Applications)'
NOBODYS="^(/Users/Shared/|/home/linuxbrew/|(/Users|/home|/Volumes)/$SYSTEM_TOPS/)"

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

# The text of $1 as a pattern that matches only itself.
literally() { printf '%s' "$1" | sed 's/[][\\.^$*+?(){}|]/\\&/g'; }

# Looks through one text for paths and names; says what it found for the file called $2.
bad=0
look_through() {
    local text="$1" called="$2" paths kind name
    paths="$(grep -aoE "$HOME_PATHS" "$text" | grep -avcE "$NOBODYS" || true)"
    if [ "${paths:-0}" -gt 0 ]; then
        printf 'release-check-private: %s holds %s path(s) inside a home or per-user folder.\n' "$called" "$paths" >&2
        bad=1
    fi
    while IFS="$(printf '\t')" read -r kind name; do
        [ "${#name}" -ge 4 ] && [ "$name" != root ] || continue
        if printf '%s' "$published" | grep -qiF -- "$name"; then continue; fi
        if grep -aiqE "(^|[^[:alnum:]])$(literally "$name")([^[:alnum:]]|\$)" "$text"; then
            printf 'release-check-private: %s holds %s.\n' "$called" "$kind" >&2
            bad=1
        fi
    done < <(own_names)
}

# The two-byte (UTF-16) texts of $1, one per line, as one-byte text.
two_byte_texts() {
    perl -0777 -ne 'while (/((?:[\x20-\xff]\x00){6,})|((?:\x00[\x20-\xff]){6,})/g) { my $text = $1 // $2; $text =~ tr/\x00//d; print "$text\n" }' "$1"
}

two_byte="$(mktemp "${TMPDIR:-/tmp}/release-check.XXXXXX")"
trap 'rm -f "${two_byte:?}"' EXIT
for file in "$@"; do
    # Read whole once, whatever is in it: a file that can not be read holds nobody knows what.
    if [ ! -f "$file" ] || [ ! -s "$file" ] || ! cat "$file" >/dev/null 2>&1 || ! two_byte_texts "$file" >"$two_byte" 2>/dev/null; then
        printf 'release-check-private: %s could not be read.\n' "$file" >&2
        exit 2
    fi
    look_through "$file" "$(basename "$file")"
    look_through "$two_byte" "$(basename "$file") (two-byte text)"
done
exit "$bad"
