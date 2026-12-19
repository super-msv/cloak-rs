#!/bin/sh
# CI: the failures in a `cargo test` log as annotations, one per failed
# test (each is cut at 4 KiB, ten at most), so every one can be read.
# Usage: ci-failures.sh TITLE test.log
title=$1
log=$2
LC_ALL=C awk -v title="$title" '
function flush() {
    if (body != "" && n < 9) {
        printf "::error title=%s: %s::%s\n", title, name, substr(body, 1, 3500)
        n++
    }
    body = ""; name = ""
}
{ line = $0; gsub(/%/, "%25", line); gsub(/\r/, "", line) }
/^---- .* stdout ----$/ { flush(); name = $2; keep = 1; next }
/^(failures:|test result:)/ { if (keep) flush(); keep = 0 }
/FAILED:|^error(\[|:)/ { if (!keep && m < 15) { misc = misc line "%0A"; m++ } }
keep { body = body line "%0A" }
END {
    flush()
    if (n == 0) printf "::error title=%s::%s\n", title, (misc == "" ? "see the log" : misc)
}' "$log"
