#!/usr/bin/env bash
#
# scan_sinks.sh - find DOM/XSS-ish sink keywords in a file and print
#                 "linenum: content: label" for every match, sorted by line number.
#
# Usage: ./scan_sinks.sh path/to/file [--separate-files|-s [outdir]]

set -uo pipefail   # dropped -e; rg's "no match" exit code is expected, not an error

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <file> [--separate-files|-s [outdir]]" >&2
    exit 1
fi

file="$1"
separate=false
outdir="sink_results"

case "${2:-}" in
    --separate-files|-s)
        separate=true
        [[ -n "${3:-}" ]] && outdir="$3"
        ;;
esac

if [[ ! -f "$file" ]]; then
    echo "File not found: $file" >&2
    exit 1
fi

patterns=(
$'innerHTML=\tinnerHTML='
$'outerHTML=\touterHTML='
$'insertAdjacentHTML\(\tinsertAdjacentHTML('
$'document\.write\(\tdocument.write('
$'document\.writeln\(\tdocument.writeln('
$'createContextualFragment\(\tcreateContextualFragment('
$'\.html\(\t.html('
$'\.append\(\t.append('
$'\.prepend\(\t.prepend('
$'\.before\(\t.before('
$'\.after\(\t.after('
$'\.wrap\(\t.wrap('
$'\$\([A-Za-z_$][\w.]*\)\t$( with variable arg'
$'dangerouslySetInnerHTML\tdangerouslySetInnerHTML'
$'v-html\tv-html'
$'\[innerHTML\]\t[innerHTML]'
$'bypassSecurityTrustHtml\tbypassSecurityTrustHtml'
$'bypassSecurityTrustUrl\tbypassSecurityTrustUrl'
$'bypassSecurityTrustResourceUrl\tbypassSecurityTrustResourceUrl'
$'\$sce\.trustAs\t$sce.trustAs'
$'eval\(\teval('
$'new Function\(\tnew Function('
$'setTimeout\(\s*["\x27]\tsetTimeout( with string arg'
$'setInterval\(\s*["\x27]\tsetInterval( with string arg'
$'\.text\s*=.*<script\t.text= on <script>'
$'location\s*=\tlocation='
$'location\.href\s*=\tlocation.href='
$'location\.assign\(\tlocation.assign('
$'location\.replace\(\tlocation.replace('
$'window\.open\(\twindow.open('
$'srcdoc=\tsrcdoc='
$'style\.cssText=\tstyle.cssText='
$'document\.domain=\tdocument.domain='
$'(href|src)="\s*\{\{.*?\}\}\s*"\tmustache href/src'
$'"\s*\{\{\{.*?\}\}\}\s*"\ttriple-mustache'
)

tmpfile=$(mktemp)
trap 'rm -f "$tmpfile"' EXIT

for entry in "${patterns[@]}"; do
    pattern="${entry%%$'\t'*}"
    label="${entry#*$'\t'}"
    rg -n --no-heading -e "$pattern" "$file" 2>/dev/null | \
        awk -v lbl="$label" '{
            n = index($0, ":");
            ln = substr($0, 1, n-1);
            content = substr($0, n+1);
            sub(/^[ \t]+/, "", content);
            print ln ": " content ": " lbl
        }' >> "$tmpfile" || true
done

sort -t: -k1,1n "$tmpfile" > "${tmpfile}.sorted"
mv "${tmpfile}.sorted" "$tmpfile"

if $separate; then
    mkdir -p "$outdir"
    # Clear out any stale files from a previous run for labels we're about to (re)write
    while IFS= read -r line; do
        label="${line##*: }"
        line_no_label="${line%: *}"   # strip ": label" off the end, keep "ln: content"
        safe_label=$(echo "$label" | tr -c '[:alnum:]_-' '_' | sed 's/_\+/_/g; s/^_//; s/_$//')
        printf '%s\n' "$line_no_label" >> "$outdir/${safe_label}.txt"
    done < "$tmpfile"
    echo "Wrote results to $outdir/ ($(find "$outdir" -name '*.txt' | wc -l) files)" >&2
else
    cat "$tmpfile"
fi