# parity

A separate Go module (`grayloki/parity`) that checks grayloki's own LogQL
parser, `internal/logql`, against Loki's parser,
`github.com/grafana/loki/v3/pkg/logql/syntax` v3.7.11. Loki's parser is
AGPL-3.0, so it is linked only here, as a test oracle; the main module never
imports it and `go.mod` here replaces `grayloki` with `../`. The `replace`
block mirrors Loki's own (see docs/design.md), minus the `pkg/push` line.

Run it from this directory with `go test ./...`. The first run downloads Loki
and its dependencies, so it needs network access.

## What is compared

`testdata/corpus.txt` holds one query per line (blank lines and lines starting
with # are skipped; trailing spaces are part of the query). For each line:

- both parsers accept it, and the canonical strings (`String()`) are equal
  after the normalisation below, or
- both reject it. The error text is not compared, only the verdict.

The corpus has well over 80 accepted and 20 rejected queries, including the
queries Grafana's Loki datasource sends for Save and test, Logs Drilldown and
Explore. `TestCorpus` fails when the corpus shrinks below 80 and 20.

grayloki's canonical form reproduces Loki's on purpose (same spacing, same
`( a , b )` rendering of label filter trees, `5m0s` offsets and so on), so the
normalisation is small. It is applied to both strings, outside quoted strings:

- backtick strings are rewritten as double-quoted Go strings (Loki prints some
  label filter regular expressions in backticks);
- `vector(x)` is rewritten with the shortest decimal form of x (Loki prints six
  decimals);
- byte sizes after a comparison operator are rewritten as exact byte counts
  (Loki prints rounded humanized units, grayloki prints exact counts).

Two intentional behaviours are not divergences because both parsers do them:
a binary operation between two literals is folded into one literal, and
`!= "x" or "y"` chains of negative line filters are expanded into one filter per
value.

## Known divergences

`testdata/divergences.txt` lists the queries where the parsers differ.
`TestDivergences` fails when a listed query stops differing, and when a listed
query is missing from this file, so nothing is skipped silently. Error
positions and messages differ from Loki's everywhere and are not compared.

### Line filters and parser stages grayloki does not support

Loki accepts them; grayloki rejects them with an "unsupported" parse error. The design contract (docs/design.md) lists only json, logfmt, label filters, drop, keep, line_format, label_format, decolorize and the four line filter operators; ip(), the pattern filters |> and !>, and the regexp and unpack stages are outside it.

- `{a="b"} |= ip("1.1.1.1")`
- `{a="b"} | foo = ip("1.1.1.1")`
- `{a="b"} |> "<_> x"`
- `{a="b"} !> "x"`
- `{a="b"} | regexp "(?P<x>.*)"`
- `{a="b"} | unpack`

### Functions grayloki does not support

Loki accepts them; grayloki rejects them with an "unsupported" parse error. The metric engine of the design contract evaluates count_over_time, rate, bytes_over_time, bytes_rate, absent_over_time, sum/avg/min/max_over_time and the vector aggregations sum, count, avg, min, max, topk, bottomk; everything else Loki knows is out of scope.

- `label_replace(rate({a="b"}[5m]), "x", "$1", "y", "(.*)")`
- `quantile_over_time(0.9, {a="b"} | unwrap x [5m])`
- `stddev_over_time({a="b"} | unwrap x [5m])`
- `stdvar_over_time({a="b"} | unwrap x [5m])`
- `first_over_time({a="b"} | unwrap x [5m])`
- `last_over_time({a="b"} | unwrap x [5m])`
- `rate_counter({a="b"} | unwrap x [5m])`
- `stddev(rate({a="b"}[5m]))`
- `stdvar(rate({a="b"}[5m]))`
- `sort(rate({a="b"}[5m]))`
- `sort_desc(rate({a="b"}[5m]))`
- `approx_topk(3, rate({a="b"}[5m]))`
- `variants(rate({a="b"}[5m])) of ({a="b"}[5m])`

### Vector matching modifiers

Loki accepts on, ignoring, group_left and group_right after a binary operator; grayloki rejects them with an "unsupported" parse error because the contract only evaluates scalar-vector and plain vector-vector operations.

- `rate({a="b"}[5m]) / on(a) rate({a="b"}[5m])`
- `rate({a="b"}[5m]) * ignoring(a) group_left rate({a="b"}[5m])`
- `sum(rate({a="b"}[5m])) / ignoring (x) sum(rate({c="d"}[5m]))`

### Go lexer leftovers

Loki scans with a copy of Go's text/scanner, so it also skips Go comments and accepts number forms Go has. grayloki implements the # comment, which is LogQL, and decimal numbers only. In label filters Loki does not even check the number: it reads 0x10 as 0.

- `{a="b"} // c`
- `{a="b"} /* c */`
- `{a="b"} | foo > 1_0`
- `1_000`
- `{a="b"} | foo > 0x10`

### Unrecognised characters

Loki's lexer turns any character it has no token for into an identifier, so
`{$="0"}` is a valid selector there (printed as `{"$"="0"}`). grayloki
rejects such characters with a lexer error.

- `{$="0"}`

### Canonical string differs

Both parsers accept; the strings differ on purpose. Loki drops an empty `by ()` from a vector aggregation while grayloki keeps it, so the tree reparses unchanged (the two forms are equivalent). Loki prints byte sizes rounded to humanized units (1KiB becomes 1.0kB, 1234567B becomes 1.2MB) and vector(x) with six decimals; grayloki prints exact byte counts and the shortest decimal. The parity test normalises the cases where Loki's rounding is lossless; these inputs are lossy on Loki's side, so they cannot be compared.

- `sum by () (rate({a="b"}[5m]))`
- `{a="b"} | foo >= 1KiB`
- `{a="b"} | foo >= 1234567B`
- `{a="b"} | foo > 5GiB`
- `vector(1e-7)`
