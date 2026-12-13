#!/usr/bin/env bash
# seeds the lab and may be run again: every step looks the object up before creating it.
# graylog: gelf input, streams app/audit/app-errors and shop/infra/security, users alice (app, shop, infra)
# and bob (all six), trusted header auth; then 300 synthetic messages and one DUALSTREAM message in
# both graylog and loki. every message carries a stable id (seed_id: seed-0001..seed-0300, dualstream-0001)
# and a timestamp derived from the anchor in .seed-anchor, so a rerun sends only the ids a store lacks.
set -euo pipefail
if (( $# != 0 )); then
  echo "usage: seed.sh" >&2
  exit 2
fi
cd "$(dirname "$0")"
GL=${GL:-http://127.0.0.1:19000}
LOKI=${LOKI:-http://127.0.0.1:13100}
GELF=${GELF:-http://127.0.0.1:12201/gelf}
ANCHOR_FILE=${ANCHOR_FILE:-.seed-anchor}
FIXTURES=301

die() { echo "seed: $*" >&2; exit 1; }

gl() { curl -sf -u admin:admin -H 'X-Requested-By: grayloki-lab' -H 'Content-Type: application/json' -X "$1" "$GL$2" ${3:+--data-binary "$3"} "${@:4}"; }
# status code only, for lookups that answer 404 when the object is absent
code() { curl -s -o /dev/null -w '%{http_code}' -u admin:admin "$@"; }
# true when the object exists, false on 404, fatal on any other answer
exists() {
  local c
  c=$(code "$@")
  case $c in 200) return 0;; 404) return 1;; *) die "lookup of ${*: -1} answered $c";; esac
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

isid=$(gl GET '/api/system/indices/index_sets?skip=0&limit=0&stats=false' | jq -r '.index_sets[] | select(.default) | .id')

if ! gl GET /api/system/inputs | jq -e '.inputs[] | select(.title=="gelf-http")' >/dev/null; then
  gl POST /api/system/inputs '{"title":"gelf-http","type":"org.graylog2.inputs.gelf.http.GELFHttpInput","global":true,"configuration":{"bind_address":"0.0.0.0","port":12201,"recv_buffer_size":1048576,"number_worker_threads":2,"enable_bulk_receiving":false,"enable_cors":false,"max_chunk_size":65536,"idle_writer_timeout":60,"decompress_size_limit":8388608,"charset_name":"UTF-8"}}' >/dev/null
fi

# mkstream title field value: stream with one exact-match rule, running; prints its id
mkstream() {
  local id
  id=$(gl GET /api/streams | jq -r --arg t "$1" '.streams[] | select(.title==$t) | .id')
  if [ -z "$id" ]; then
    id=$(gl POST /api/streams "$(jq -nc --arg t "$1" --arg f "$2" --arg v "$3" --arg i "$isid" '{entity:{title:$t,description:($t+" logs"),index_set_id:$i,rules:[{field:$f,type:1,value:$v,inverted:false}],matching_type:"AND",remove_matches_from_default_stream:true}}')" | jq -r .stream_id)
  fi
  if gl GET "/api/streams/$id" | jq -e '.disabled' >/dev/null; then
    gl POST "/api/streams/$id/resume" >/dev/null
  fi
  echo "$id"
}
app=$(mkstream app facility app)
audit=$(mkstream audit facility audit)
apperr=$(mkstream app-errors level_name error)
# streams of the shop that loggen simulates
shop=$(mkstream shop facility shop)
infra=$(mkstream infra facility infra)
security=$(mkstream security facility security)

mkuser() {
  if ! exists -H 'X-Requested-By: grayloki-lab' "$GL/api/users/$1"; then
    gl POST /api/users "$(jq -nc --arg u "$1" '{username:$u,password:($u+"-Passw0rd!"),email:($u+"@lab.local"),first_name:$u,last_name:"lab",roles:["Reader"],permissions:[]}')" >/dev/null
  fi
  gl GET "/api/users/$1" | jq -r .id
}
alice=$(mkuser alice)
bob=$(mkuser bob)
# a share call states the whole grantee set of the stream, so repeating it changes nothing
gl POST "/api/authz/shares/entities/grn::::stream:$app" "{\"selected_grantee_capabilities\":{\"grn::::user:$alice\":\"view\",\"grn::::user:$bob\":\"view\"}}" >/dev/null
gl POST "/api/authz/shares/entities/grn::::stream:$audit" "{\"selected_grantee_capabilities\":{\"grn::::user:$bob\":\"view\"}}" >/dev/null
gl POST "/api/authz/shares/entities/grn::::stream:$apperr" "{\"selected_grantee_capabilities\":{\"grn::::user:$bob\":\"view\"}}" >/dev/null
for id in "$shop" "$infra"; do
  gl POST "/api/authz/shares/entities/grn::::stream:$id" "{\"selected_grantee_capabilities\":{\"grn::::user:$alice\":\"view\",\"grn::::user:$bob\":\"view\"}}" >/dev/null
done
gl POST "/api/authz/shares/entities/grn::::stream:$security" "{\"selected_grantee_capabilities\":{\"grn::::user:$bob\":\"view\"}}" >/dev/null
gl PUT /api/system/authentication/http-header-auth-config '{"enabled":true,"username_header":"Remote-User"}' >/dev/null

# grafana creates alice and bob from the ldap directory on their first login (grafana/ldap.toml, role Editor),
# with no local grafana password; a local user of the same login would be linked instead and keep its
# password, so the lab grafana volume holds no such users (README.md)

# the anchor is the timestamp of seed-0001, chosen once; later ids follow at 12 s steps
if [ ! -s "$ANCHOR_FILE" ]; then
  jq -nr 'now - 4200 | floor | todate' >"$ANCHOR_FILE"
fi
anchor_ms=$(jq -rn --arg a "$(cat "$ANCHOR_FILE")" '$a | fromdateiso8601 * 1000')

# one json object per fixture: id, timestamp in ms, service, level, syslog level, facility, text, trace id
fixtures() {
  jq -nc --argjson a "$anchor_ms" '
    ["web","api","db"] as $svcs | ["info","info","info","warn","error","debug"] as $lvls
    | ["login","delete","grant"] as $acts | [200,200,201,404,500] as $st | ["GET","POST"] as $m
    | {info:6,warn:4,error:3,debug:7} as $gl
    | def id($p; $n): $p + ("0000" + ($n | tostring))[-4:];
    (range(0;300) as $k
      | $svcs[$k % 3] as $svc | $lvls[$k % 6] as $lvl
      | (if $k % 10 == 0
          then {fac:"audit", text:"AUDIT user=u\($k % 7) action=\($acts[$k % 3]) target=res-\($k % 5)"}
          else {fac:"app", text:"\($svc) request id=\($k) status=\($st[$k % 5]) duration_ms=\(($k * 37) % 900) msg=\"handled \($m[$k % 2]) /v1/items/\($k % 13)\""} end) as $x
      | {id:id("seed-"; $k + 1), ts:($a + $k * 12000), svc:$svc, lvl:$lvl, gl_lvl:$gl[$lvl], fac:$x.fac, text:$x.text, trace:"tr\($k % 17)"}),
    {id:"dualstream-0001", ts:($a + 300 * 12000), svc:"web", lvl:"error", gl_lvl:3, fac:"app", text:"DUALSTREAM probe error", trace:null}'
}
fixtures >"$tmp/all.json"
[ "$(wc -l <"$tmp/all.json" | tr -d ' ')" = "$FIXTURES" ] || die "fixture generator did not produce $FIXTURES ids"

# ids a store already holds, one per line: graylog by aggregate, loki by a metric over structured metadata
graylog_ids() {
  local query
  query=$(jq -nc --argjson a "$anchor_ms" '{query:"_exists_:seed_id",timerange:{type:"absolute",from:((($a - 60000) / 1000) | floor | todate),to:((now + 3600) | floor | todate)},group_by:[{field:"seed_id",limit:1000}],metrics:[{function:"count"}]}')
  gl POST /api/search/aggregate "$query" --max-time 10 | jq -r '.datarows[][0]'
}
loki_ids() {
  local span=$(( $(date +%s) - anchor_ms / 1000 + 120 ))
  curl -sf --max-time 10 -G "$LOKI/loki/api/v1/query" --data-urlencode "query=sum by (seed_id) (count_over_time({service_name=~\".+\"}[${span}s]))" |
    jq -r '.data.result[].metric.seed_id // empty'
}
# fixtures whose id is not in the file $1
missing() {
  jq -c --rawfile ids "$1" '($ids | split("\n") | map(select(. != "") | {(.): true}) | add // {}) as $have | select($have[.id] | not)' "$tmp/all.json"
}

wait_for_fixtures() {
  local store=$1 read_ids=$2 attempt remaining
  for ((attempt = 1; attempt <= 90; attempt++)); do
    "$read_ids" >"$tmp/ready.ids"
    remaining=$(missing "$tmp/ready.ids" | wc -l | tr -d ' ')
    if (( remaining == 0 )); then
      return
    fi
    if (( attempt < 90 )); then
      sleep 1
    fi
  done
  die "incomplete seed: $store is missing $remaining of $FIXTURES fixture ids after 90 checks"
}

graylog_ids >"$tmp/gl.ids"
missing "$tmp/gl.ids" >"$tmp/gl.missing"
jq -c '{version:"1.1",host:"\(.svc)-1",short_message:.text,timestamp:(.ts / 1000),level:.gl_lvl,_facility:.fac,_service:.svc,_level_name:.lvl,_seed_id:.id} + (if .trace then {_trace_id:.trace} else {} end)' "$tmp/gl.missing" >"$tmp/gl.gelf"
while IFS= read -r msg; do
  curl -sf -o /dev/null -X POST "$GELF" --data-binary "$msg"
done <"$tmp/gl.gelf"
wait_for_fixtures graylog graylog_ids

loki_ids >"$tmp/loki.ids"
missing "$tmp/loki.ids" >"$tmp/loki.missing"
if [ -s "$tmp/loki.missing" ]; then
  jq -sc '{streams: map({stream:{service_name:.svc,facility:.fac,host:"\(.svc)-1",level:.lvl},values:[[((.ts | tostring) + "000000"), .text, ({seed_id:.id} + (if .trace then {trace_id:.trace} else {} end))]]})}' "$tmp/loki.missing" |
    curl -sf -X POST -H 'Content-Type: application/json' "$LOKI/loki/api/v1/push" --data-binary @-
fi
wait_for_fixtures loki loki_ids
echo "seeded: anchor=$(cat "$ANCHOR_FILE") app=$app audit=$audit app-errors=$apperr alice=$alice bob=$bob graylog_sent=$(wc -l <"$tmp/gl.missing" | tr -d ' ') loki_sent=$(wc -l <"$tmp/loki.missing" | tr -d ' ')"
