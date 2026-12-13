# Loki 3.7.11 response fixtures

Captured on 2026-12-10 from the seeded lab Loki on loopback. The JSON files contain whole HTTP response bodies. `tail.json` contains the payload of the first WebSocket data frame. `parse-error.status` and `parse-error.txt` contain the HTTP status and exact plain-text body from the malformed query.

Queries that use a range send `start=1796899400` and `end=1796899520`. The selector is `{service_name="db"}` unless a row specifies another query.

| Fixture | Path under `/loki/api/v1/` | Request details |
| --- | --- | --- |
| `streams`, `streams-categorized` | `query_range` | Selector with `\| logfmt`, `limit=2`. The second request uses `categorize-labels`. |
| `matrix` | `query_range` | `sum(count_over_time({service_name="db"}[30s]))`, `step=30s` |
| `vector`, `scalar` | `query` | `vector(1)+vector(1)` and `1+1`, both with `time=1796899520` |
| `labels`, `label-values` | `labels`, `label/service_name/values` | Range only |
| `series` | `series` | Selector as `match[]` |
| `index-stats` | `index/stats` | Selector as `query`. The response contains zero counts. |
| `index-volume`, `index-volume-range` | `index/volume`, `index/volume_range` | Selector as `query`, `limit=4`, with `step=30s` for the range endpoint |
| `detected-labels` | `detected_labels` | Selector as `query` |
| `detected-fields`, `detected-field-values` | `detected_fields`, `detected_field/status/values` | Selector as `query`, `limit=10`, `line_limit=10` |
| `patterns` | `patterns` | `{service_name="no-such-wire-fixture-service"}`, `step=30s` |
| `drilldown-limits`, `buildinfo` | `drilldown-limits`, `status/buildinfo` | No query parameters |
| `tail` | `tail` | Selector as `query`, `start=1796899400`, `limit=2` |
| `parse-error` | `query_range` | `{` as `query` |
