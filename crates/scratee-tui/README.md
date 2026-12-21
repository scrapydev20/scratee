# scratee-tui

An interactive terminal explorer for SCRATEE. The ranked terms sit on the
left. The right pane shows where the selected term occurs in the source, with
each hit highlighted by its exact UTF-8 byte span.

```text
 scratee ci-failure.log · logs · 20 lines · 14 terms
┌ terms ───────────────────────────────┐┌ OOMKilled ──────────────────────────────── hit 1/1 · line 15 ┐
│#  term                          count││13 │ error fetch failed: ERR_CONNECTION_RESET TypeError: fetch│
│1  CrashLoopBackOff                  1││13 │     at node:internal/deps/undici/undici:13502:13         │
│2  ECONNREFUSED                      1││13 │     at async getPaymentIntent (/var/task/.next/server/app│
│3  ERR_CONNECTION_RESET              1││14 │ Network connection lost: ECONNREFUSED 10.0.3.7:5432 Error│
│4  ETIMEDOUT                         1││15 ┃  Container api in pod checkout-7d9f8 was OOMKilled (exit │
│5  NullPointerException              1││16 │  Back-off restarting failed container; pod status CrashLo│
│6  OOMKilled                         1││17 │ Exception in thread "main" java lang NullPointerException│
│7  SIGKILL                           1││18 │     at com acme billing InvoiceService render(InvoiceServ│
└──────────────────────────────────────┘└ error_code · score 0.667 · 1× ───────────────────────────────┘
 j/k navigate · / filter · f focus-failures · n/N next/prev hit · e export JSON · ? help · q quit
```

Line 13 appears three times because that input line is an NDJSON record
whose stack trace spans several normalized lines.

It reads the same inputs as the `scratee` CLI, and runs the same libraries on
them, so the terms and spans match the CLI's JSON:

| Input | Read with | Spans index |
|---|---|---|
| `.md`, `.mdx`, `.markdown` | `scratee-core` (`default-tech`) | the file |
| `.log` | `scratee-log` (`logs`) | the normalized log text; line numbers are input lines |
| `.pdf` | `scratee-pdf` (`default-tech`) | each page's normalized text |
| anything else | `scratee-core` (`default-tech`) | the file, decoded as UTF-8 (invalid bytes become `U+FFFD`) |

Nothing is sent over the network.

## Install and run

```bash
cargo install scratee-tui        # Rust 1.100+
```

Then point it at any Markdown, log, PDF or plain-text file:

```bash
scratee-tui spec.md
scratee-tui build.log --focus-failures
scratee-tui path/to/spec.pdf --top-k 50

# Compare a failing CI run against a passing one
scratee-tui failing.log --baseline passing.log
```

To build or run from a clone:

```bash
cargo run -p scratee-tui -- fixtures/sample-doc.md
cargo run -p scratee-tui -- crates/scratee-log/tests/fixtures/ci-failure.log --focus-failures
cargo run -p scratee-tui -- crates/scratee-log/tests/fixtures/ci-failure.log \
  --baseline crates/scratee-tui/tests/fixtures/ci-pass.log
```

`cargo build --release -p scratee-tui` builds `target/release/scratee-tui`
(`scratee-tui.exe` on Windows).

| Option | Meaning |
|---|---|
| `<PATH>` | The file to open. |
| `--profile <NAME\|FILE>` | A built-in profile (`default-tech`, `logs`) or a TOML profile file. Default: `logs` for `.log`, `default-tech` otherwise. |
| `--top-k <N>` | Keep at most N terms. |
| `--focus-failures` | Start with focus-failures on (`.log` only). |
| `--baseline <FILE>` | A passing run to compare against. Terms it never mentions are marked new. See [Baseline comparison](#baseline-comparison). |
| `--max-mb <N>` | Refuse files larger than N MiB, checked before reading. Default 64; `0` removes the limit. |
| `--color <WHEN>` | `auto` (default), `always` or `never`. `auto` turns colors off when `NO_COLOR` is set and not empty, unless `CLICOLOR_FORCE` is set to something other than `0`. These are the same rules the `scratee` CLI uses. |

## Keys

| Key | Action |
|---|---|
| `?` | Show all keys and which kinds are hidden. Any key closes it. |
| `j` / `k`, `↓` / `↑` | Move the selection. `PageDown` / `PageUp` move 10 rows. |
| `g` / `G`, `Home` / `End` | Jump to the first or last term. |
| `n` / `N`, `→` / `←` | Next or previous hit of the selected term. Wraps around. |
| `/` | Filter terms by substring, case-insensitive, as you type. `Enter` keeps the filter, `Esc` clears it. |
| `1` – `6` | Hide or show a kind: `1` `cve_id`, `2` `standard_id`, `3` `error_code`, `4` `function_symbol`, `5` `identifier`, `6` `acronym`. This works together with the text filter. |
| `b` | List only terms new since the `--baseline`, or all terms again. |
| `s` | Sort by score (rank), then by count, then by first appearance (page, then position), then back to score. Ties keep rank order. |
| `J` / `K` | Scroll the source one line down or up. |
| `Ctrl-d` / `Ctrl-u` | Scroll the source half a page. Scrolling stops at the start and end of the text. A new term or hit centers the view again. |
| `Enter` | Show the source full-screen. `Enter` or `Esc` returns. |
| `f` | Toggle focus-failures and extract again: only failure lines and the 3 lines on either side (`.log` only). |
| `e` | Export the listed terms to `<input_stem>.scratee.json` next to the input. |
| `q`, `Ctrl-C` | Quit. |
| `Esc` | Back out one step: leave full-screen, then clear the filter, then quit. |

## Display

- **Header:** file name, format (`markdown`, `logs`, `pdf`, `text`), lines or
  pages, the number of terms (`7/42` while a filter or kind toggle narrows
  the list), and
  `focus-failures` when it is on. A `--profile` other than the default for
  the format is shown in parentheses.
- **Terms:** `#` (rank in the full result), `term`, `kind`, `score` and
  `count`. The `kind` colors are coral for `error_code`, amber for `cve_id`,
  cyan for `standard_id` and `identifier`, blue for `function_symbol` and
  slate for `acronym`. When the pane is narrower than 46 columns, only `#`,
  `term` (colored by kind) and `count` are shown. The bottom border shows
  the sort order and hidden kinds when they are not the defaults.
- **Context:** the lines around the hit. The hit line has an amber `┃`
  gutter, and the hit itself is drawn in amber reverse video. Other hits of
  the same term in view are underlined. Log failure lines have coral line
  numbers. If the hit line is too long to show the hit, the lines that do
  not fit all scroll left by the same amount, marked with `…`. Lines that
  fit are shown whole. After `J`/`K` or `Ctrl-d`/`Ctrl-u` the title says
  `scrolled`.
- **Footer:** the main keys (`f` only for logs, `b` only with a baseline),
  plus a short message after `f`, `b`, `e`, `s` or a kind toggle, which
  clears after 4 seconds.

Colors are foreground-only from the 256-color palette, plus reverse video
for the selection, so your terminal's background and theme show through.
With colors off, the same distinctions come from bold (hit gutter, failure
line numbers, errors), dim (borders and hints), reverse video (the hit and
the selection) and underline (other hits).
Below 72 columns the panes stack vertically. Below 30×6 only a "window too
small" note is drawn.

## Baseline comparison

A failing log is full of terms that were there when the job passed too:
flaky retries, standing advisories, component names. With
`--baseline <passing.log>`, the TUI extracts the passing run as well and
marks every term the passing run never mentions:

```text
 scratee ci-failure.log · logs · 20 lines · 14 terms · vs ci-pass.log: 10 new
┌ terms ──────────────────────────────────────────────────┐
│#  term                  kind            score count base│
│1  CrashLoopBackOff      error_code      0.667     1 new │
│2  ECONNREFUSED          error_code      0.667     1 new │
│3  ERR_CONNECTION_RESET  error_code      0.667     1 new │
│4  ETIMEDOUT             error_code      0.667     1    1│
│5  NullPointerException  error_code      0.667     1 new │
│6  OOMKilled             error_code      0.667     1 new │
│7  SIGKILL               error_code      0.667     1 new │
│8  TS2322                error_code      0.667     1 new │
│9  TypeError             error_code      0.667     1 new │
│10 CVE-2026-18421        cve_id          0.559     1    1│
```

- The header gives the number of new terms. The `base` column shows how
  often the passing run had each term, or `new`. In the compact layout, new
  terms get a `+` before them instead. The context pane's bottom border says
  `new since baseline` or `baseline N×`.
- `b` lists only the new terms. This works together with `/`, the kind
  toggles, the sort and focus-failures.
- Terms are matched by their normalized form (`econnrefused`), whatever
  their kind.
- The baseline is extracted whole, without `--top-k` or focus-failures. A
  passing log usually has no failure lines, and narrowing it would make every
  term look new. It uses the same profile as the main file and the same
  `--max-mb` limit.
- Terms that appear only in the passing run are not shown.

## Export

`e` writes indented UTF-8 JSON with `std::fs::write`. This avoids the UTF-16
output that Windows PowerShell 5.1 gives with `>` redirection. The file holds
what the list shows: the `top_k` cap, the filter and the hidden kinds all
apply, and `metadata_tags` is recomputed to match. Terms stay in rank
order whatever the sort.

```json
{
  "source": "crates/scratee-log/tests/fixtures/ci-failure.log",
  "format": "logs",
  "focus_failures": false,
  "filter": "err",
  "hidden_kinds": ["acronym"],
  "baseline": { "source": "ci-pass.log", "new_only": true, "new_terms": ["err_connection_reset"] },
  "result": { "engine_version": "0.2.0", "profile": "logs", "terms": [ … ] }
}
```

`result` uses the library schema for the format: `ExtractionResult`
(`scratee-core`), `LogExtractionResult` (`scratee-log`) or
`PdfExtractionResult` (`scratee-pdf`). For a PDF, the per-page term lists
are filtered as well. `top_k`, `filter`, `hidden_kinds` and `baseline`
appear only when they are set. `baseline.new_terms` lists the normalized
forms of the exported terms that the baseline never mentions, in rank order.
Spans are never capped, unlike the CLI's default JSON.

## Guarantees

- No `.unwrap()` or `.expect()` outside tests. All slicing for highlights
  goes through `str::get`. A span that is out of range or not on a `char`
  boundary is drawn without a highlight instead of panicking.
- Control characters in the source are drawn as spaces, and tabs as four
  spaces, so file contents cannot move the cursor.
- Files over the `--max-mb` limit (64 MiB by default) are refused before
  anything is read, so a huge log cannot freeze the terminal.
- The terminal is restored (raw mode off, main screen back) when you quit,
  when an error occurs and when the program panics.
- `ratatui` and `crossterm` are dependencies of this crate only (ADR-010).
