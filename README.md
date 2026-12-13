# grayloki

grayloki answers Grafana's Loki datasource from Graylog, querying Graylog as the signed-in Grafana user so Graylog stream permissions apply. Grafana's Logs Drilldown accepts only Loki datasources, which is why grayloki speaks the Loki read API instead of being a Graylog plugin.

- Design contract: `docs/design.md`
- Research and option comparison: `docs/research/2026-12-10-options.md`
- Lab stand (Graylog, Grafana, Loki, request sniffer): `lab/README.md`

Build: `go build ./cmd/grayloki`. Status: under construction.
