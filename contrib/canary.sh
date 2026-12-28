#!/bin/sh
# Builds this month's warrant canary statement, unsigned, for the
# maintainer to read and sign. Everything it fetches goes through cloak.
#
#   contrib/canary.sh            # writes canary-unsigned.txt here
#   contrib/canary.sh FILE       # or to FILE
#
# Then, after reading it (it's your statement, not the script's):
#
#   gpg --local-user 3996EED660E2695DB052258D6A6E2EF9D8801F24 \
#       --clearsign --output site/canary.txt canary-unsigned.txt
#
# and commit site/canary.txt. Never sign it from a script or an agent.
set -eu

out=${1:-canary-unsigned.txt}
fpr=3996EED660E2695DB052258D6A6E2EF9D8801F24

fetch() { cloak fetch --raw --timeout 60 "$1"; }

today=$(date -u +%Y-%m-%d)
next=$(date -u -d "$today +1 month" +%Y-%m-%d 2>/dev/null ||
    date -u -v+1m +%Y-%m-%d)

height=$(fetch https://mempool.space/api/blocks/tip/height | tr -dc 0-9)
hash=$(fetch https://mempool.space/api/blocks/tip/hash | tr -dc 0-9a-f)
case $height in
'' | *[!0-9]*) echo "canary.sh: couldn't read the latest Bitcoin block" >&2; exit 1 ;;
esac
[ ${#hash} -eq 64 ] || { echo "canary.sh: the block hash looks wrong: $hash" >&2; exit 1; }

# Three current headlines: proof the statement wasn't written in advance.
# Fetched text, so no control characters (a terminal escape could hide a
# line from the maintainer reading the file before signing it): C0 and
# DEL by tr; C1 (U+0080-U+009F, which some terminals take as escapes) and
# the bidi controls (U+202A-U+202E, U+2066-U+2069, U+200E, U+200F,
# U+061C, which reorder what's shown) by their UTF-8 bytes.
c1=$(printf '\302[\200-\237]')
bidi1=$(printf '\342\200[\216\217\252-\256]')
bidi2=$(printf '\342\201[\246-\251]')
alm=$(printf '\330\234')
headlines=$(fetch https://feeds.bbci.co.uk/news/world/rss.xml |
    sed -n 's/.*<title><!\[CDATA\[\(.*\)\]\]><\/title>.*/\1/p' |
    sed -n 2,4p | tr -d '\000-\010\013-\037\177' |
    LC_ALL=C sed -e "s/$c1//g" -e "s/$bidi1//g" -e "s/$bidi2//g" -e "s/$alm//g" |
    cut -c1-200 | sed 's/^/  - /')
[ -n "$headlines" ] || { echo "canary.sh: couldn't read the headlines" >&2; exit 1; }

cat >"$out" <<EOF
cloak warrant canary

Date: $today

As of the date above, the maintainer of cloak states:

1. No warrants, subpoenas, national security letters, court orders or
   gag orders concerning cloak, its users or its maintainer have been
   received.
2. No searches or seizures of the project's assets, accounts,
   infrastructure or signing keys have taken place.
3. No one has asked for a backdoor, or for cloak's code, release builds,
   signing keys or relay to be weakened, and none has been added.
4. No user data has been disclosed. The relay holds only encrypted
   messages and keeps nothing that identifies who called it.
5. The signing key below remains under the maintainer's sole control.

Proof this was written today:

  Bitcoin block $height
  $hash

  Headlines (BBC News, world):
$headlines

The next statement is due by $next. If it is late, missing, or isn't
signed by the key below, assume something is wrong.

A canary can't prove a negative: someone coerced into publishing a false
statement can still publish one. It only says what the maintainer is
willing to sign.

Signing key: $fpr
Public key:  https://cloak-rs.com/pubkey.txt
Check:       gpg --import pubkey.txt && gpg --verify canary.txt
EOF
echo "Wrote $out. Read it, then sign it:"
echo "  gpg --local-user $fpr --clearsign --output site/canary.txt $out"
