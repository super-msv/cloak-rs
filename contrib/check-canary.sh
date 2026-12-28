#!/bin/sh
# Checks the warrant canary (site/canary.txt): its signature must verify
# against site/pubkey.txt, made by the project's key, and its date must be
# no more than 35 days old (it's renewed monthly).
#
#     contrib/check-canary.sh          # exit 1 if either fails
#
# In GitHub Actions each problem is also printed as a warning annotation.
# This only checks the canary: it never changes or signs it.
set -eu

FINGERPRINT=3996EED660E2695DB052258D6A6E2EF9D8801F24
MAX_DAYS=35

root=$(cd "$(dirname "$0")/.." && pwd)
canary="$root/site/canary.txt"
pubkey="$root/site/pubkey.txt"

problems=0
problem() {
    echo "canary: $1" >&2
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "::warning file=site/canary.txt::$1"
    fi
    problems=$((problems + 1))
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The signature, against the key in the repository alone (not anyone's
# keyring), and by the expected key. gpgv writes out the text the
# signature covers: everything below is read from that alone, so lines
# added around the signed block (a newer Date:, say) count for nothing.
gpg --batch --quiet --dearmor <"$pubkey" >"$tmp/keyring.gpg"
: >"$tmp/signed"
if status=$(gpgv --keyring "$tmp/keyring.gpg" --status-fd 1 --output "$tmp/signed" "$canary" 2>/dev/null); then
    signer=$(printf '%s\n' "$status" | awk '$2 == "VALIDSIG" { print $3; exit }')
    primary=$(printf '%s\n' "$status" | awk '$2 == "VALIDSIG" { print $NF; exit }')
    if [ "$signer" != "$FINGERPRINT" ] && [ "$primary" != "$FINGERPRINT" ]; then
        problem "signed by ${signer:-an unknown key}, not $FINGERPRINT"
    fi
else
    problem "the signature doesn't verify against site/pubkey.txt"
    : >"$tmp/signed"
fi

# The date it states, in the signed text.
date=$(sed -n 's/^Date: \([0-9-]*\).*/\1/p' "$tmp/signed" | head -n 1)
if [ -z "$date" ]; then
    problem "no Date: line in the signed text"
else
    then_s=$(date -u -d "$date" +%s 2>/dev/null || echo "")
    if [ -z "$then_s" ]; then
        problem "can't read the date $date"
    else
        age=$((($(date -u +%s) - then_s) / 86400))
        if [ "$age" -lt -1 ]; then
            problem "dated $date, in the future: a canary is signed on its date"
        elif [ "$age" -gt "$MAX_DAYS" ]; then
            problem "dated $date, $age days ago (more than $MAX_DAYS): sign a new one"
        else
            echo "canary: signed by $FINGERPRINT, dated $date ($age days ago)"
        fi
    fi
fi

[ "$problems" -eq 0 ]
