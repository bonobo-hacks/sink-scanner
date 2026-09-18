# scan_sinks.sh

A static-analysis grep helper for finding potential XSS sinks in source files —
DOM-manipulation calls, template constructs, and other patterns that are
commonly abused for injection (`innerHTML=`, `document.write(`, `v-html`,
`dangerouslySetInnerHTML`, mustache-style template interpolation, `eval(`,
etc.).

**This is a triage tool, not a complete audit.** It flags _candidate_ sink
locations by pattern match. It does not trace where the value passed to the
sink actually comes from — confirming whether a match is reachable from
untrusted/user-controlled input (source mapping / taint analysis) is a
separate, manual step you still need to do.

## Requirements

- `bash`
- [`ripgrep`](https://github.com/BurntSushi/ripgrep) (`rg`) on `PATH`
- Standard `awk`, `sed`, `sort`, `mktemp` (present on any normal Linux/macOS shell)

## Usage

```bash
./scan_sinks.sh <file> [--separate-files|-s [outdir]]
```

### Default mode (single combined output)

```bash
./scan_sinks.sh app.js
```

Prints every match to stdout, one per line, sorted by line number:

```
12: el.innerHTML = userInput;: innerHTML=
47: const tpl = `<a href="{{ url }}">link</a>`;: mustache href/src
```

Format: `line_number: matched_line_content: pattern_label`

### Separate-files mode

```bash
./scan_sinks.sh app.js -s
./scan_sinks.sh app.js --separate-files /tmp/results
```

Instead of printing to stdout, creates an output directory (default
`sink_results/`, or the path you pass as the second argument) with **one file
per pattern class**, named after the pattern label (e.g. `innerHTML_.txt`,
`triple-mustache.txt`, `dangerouslySetInnerHTML.txt`).

Each file contains only that pattern's matches, in the format:

```
line_number: matched_line_content
```

(the pattern label is omitted from the file contents since the filename
already identifies it).

A summary line, e.g. `Wrote results to sink_results/ (6 files)`, is printed
to stderr when this mode finishes.

## What it looks for

The script checks for a fixed set of known sink-ish patterns across a few
categories:

- **Direct DOM injection** — `innerHTML=`, `outerHTML=`, `insertAdjacentHTML(`,
  `document.write(`, `document.writeln(`, `createContextualFragment(`
- **jQuery-style DOM mutation** — `.html(`, `.append(`, `.prepend(`,
  `.before(`, `.after(`, `.wrap(`, `$(...)` called with a variable argument
- **Framework template sinks** — `dangerouslySetInnerHTML` (React), `v-html`
  (Vue), `[innerHTML]` (Angular binding), Angular's
  `bypassSecurityTrust*` / `$sce.trustAs`
- **Code execution** — `eval(`, `new Function(`, `setTimeout(`/`setInterval(`
  called with a string argument
- **Navigation / URL sinks** — `location =`, `location.href =`,
  `location.assign(`, `location.replace(`, `window.open(`
- **Misc HTML/attribute sinks** — `srcdoc=`, `style.cssText=`,
  `document.domain=`, mustache-style `href`/`src` interpolation
  (`href="{{ ... }}"`), triple-mustache (`{{{ ... }}}`, unescaped in some
  templating engines)

Matching is pattern-based (via `rg`), not AST-aware, so it will produce false
positives (e.g. matches inside comments or strings) and can miss
sinks expressed in unusual ways. Treat results as a starting point for
manual/source review, not a verdict.

## Next steps after running this

1. Review each flagged line and file.
2. For each match, trace backward: where does the value passed to the sink
   originate? Is it attacker-controlled (URL params, form input, API
   responses, `postMessage`, etc.)?
3. Confirm whether the value is escaped/sanitized before reaching the sink.
4. Discard false positives; prioritize confirmed sinks for remediation.
