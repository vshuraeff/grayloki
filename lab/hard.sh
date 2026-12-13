#!/usr/bin/env bash
# adds messages that graylog accepts and that are hard to serve as loki streams; may be run again.
# run seed.sh first. bob reads hard/messages.jsonl (2026-12-09 09:00 to 10:00 UTC) in the streams torture,
# torture-alt, two streams named Twin and one with an awkward title. carol, whose graylog time zone is
# Asia/Kolkata, reads the messages made below (14:00 to 15:00 UTC): stored in two index sets at once, with
# 1800 field names, with a text level, with lists as values, and with a copy for a stream that carol cannot read.
# alice reads none of them.
set -euo pipefail
if (( $# != 0 )); then
  echo "usage: hard.sh" >&2
  exit 2
fi
cd "$(dirname "$0")"
GL=${GL:-http://127.0.0.1:19000}
GELF=${GELF:-http://127.0.0.1:12201/gelf}

die() { echo "hard: $*" >&2; exit 1; }
gl() { curl -sf -u admin:admin -H 'X-Requested-By: grayloki-lab' -H 'Content-Type: application/json' -X "$1" "$GL$2" ${3:+--data-binary "$3"}; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

gl GET '/api/system/indices/index_sets?skip=0&limit=0&stats=false' >"$tmp/sets.json"
# mkset title prefix: index set with the settings of the default one; prints its id
mkset() {
  local id
  id=$(jq -r --arg t "$1" '.index_sets[] | select(.title==$t) | .id' "$tmp/sets.json")
  if [ -z "$id" ]; then
    id=$(gl POST /api/system/indices/index_sets "$(jq -c --arg t "$1" --arg p "$2" '.index_sets[] | select(.default)
      | {shards, replicas, index_optimization_max_num_segments, index_optimization_disabled, field_type_refresh_interval,
         rotation_strategy_class, rotation_strategy, retention_strategy_class, retention_strategy, data_tiering,
         index_analyzer, use_legacy_rotation}
      | with_entries(select(.value != null))
      + {title:$t, description:"grayloki lab: hard messages", index_prefix:$p, writable:true, creation_date:(now | todate)}' "$tmp/sets.json")" | jq -r .id)
    # level is text in this index set, as it is where an input or a pipeline stores names.
    if [ "$1" = level-text ]; then
      gl PUT /api/system/indices/mappings "$(jq -nc --arg i "$id" '{index_sets:[$i],field:"level",type:"string",rotate:true}')" >/dev/null
    fi
  fi
  echo "$id"
}

user_id() { gl GET "/api/users/$1" | jq -r .id; }
bob=$(user_id bob) || die "no user bob: run seed.sh first"
if ! carol=$(user_id carol); then
  # every lab user's password derives from the login, as in seed.sh
  gl POST /api/users "$(jq -nc --arg u carol '{username:$u,password:($u+"-Passw0rd!"),email:($u+"@lab.local"),first_name:$u,last_name:"lab",roles:["Reader"],permissions:[],timezone:"Asia/Kolkata"}')" >/dev/null
  carol=$(user_id carol)
fi

gl GET /api/streams >"$tmp/streams.json"
# mkstream user index-set title facility: running stream shared with one user, or with none; prints its id
mkstream() {
  local id
  id=$(jq -r --arg t "$3" --arg v "$4" '.streams[] | select(.title==$t and any(.rules[]; .value==$v)) | .id' "$tmp/streams.json")
  if [ -z "$id" ]; then
    id=$(gl POST /api/streams "$(jq -nc --arg t "$3" --arg v "$4" --arg i "$2" '{entity:{title:$t,description:"hard messages",index_set_id:$i,rules:[{field:"facility",type:1,value:$v,inverted:false}],matching_type:"AND",remove_matches_from_default_stream:true}}')" | jq -r .stream_id)
    gl POST "/api/streams/$id/resume" >/dev/null
  fi
  if [ -n "$1" ]; then
    gl POST "/api/authz/shares/entities/grn::::stream:$id" "{\"selected_grantee_capabilities\":{\"grn::::user:$1\":\"view\"}}" >/dev/null
  fi
  echo "$id"
}

a=$(mkset torture-a torturea)
b=$(mkset torture-b tortureb)
mkstream "$bob" "$a" torture torture >/dev/null
mkstream "$bob" "$b" torture-alt torture-alt >/dev/null
mkstream "$bob" "$a" 'Odd "title", with (всё) \ & {spaces}|,' torture-odd >/dev/null
mkstream "$bob" "$a" Twin torture-twin1 >/dev/null
mkstream "$bob" "$b" Twin torture-twin2 >/dev/null
a=$(mkset carol-a carola)
b=$(mkset carol-b carolb)
mkstream "$carol" "$a" copy-a copied >/dev/null
mkstream "$carol" "$b" copy-b copied >/dev/null
mkstream "$carol" "$a" half-hidden half-hidden >/dev/null
mkstream "" "$b" hidden half-hidden >/dev/null
arrays=$(mkstream "$carol" "$a" arrays arrays)
lists=$(mkstream "$carol" "$a" lists lists)
mkstream "$carol" "$(mkset wide-a widea)" wide-a wide-a >/dev/null
mkstream "$carol" "$(mkset wide-b wideb)" wide-b wide-b >/dev/null
mkstream "$carol" "$(mkset level-text leveltext)" level-text level-text >/dev/null

# a gelf field holds no list; pipeline rules make them.
# mklists title stream facility actions
mklists() {
  local pipeline
  if gl GET /api/system/pipelines/pipeline | jq -e --arg t "$1" 'any(.[]; .title==$t)' >/dev/null; then
    return
  fi
  gl POST /api/system/pipelines/rule "$(jq -nc --arg t "$1" --arg f "$3" --arg a "$4" '{title:$t,description:"",source:"rule \"\($t)\"\nwhen has_field(\"facility\") && to_string($message.facility) == \"\($f)\"\nthen\n\($a)\nend"}')" >/dev/null
  pipeline=$(gl POST /api/system/pipelines/pipeline "$(jq -nc --arg t "$1" '{title:$t,description:"",source:"pipeline \"\($t)\"\nstage 0 match either\nrule \"\($t)\"\nend"}')" | jq -r .id)
  gl POST /api/system/pipelines/connections/to_pipeline "{\"pipeline_id\":\"$pipeline\",\"stream_ids\":[\"$2\"]}" >/dev/null
  # the message processors reload streams and pipelines within seconds.
  sleep 5
}
mklists 'lab arrays' "$arrays" arrays 'set_field("service", ["svc-a","svc-b"]); set_field("tags", ["x","y"]); set_field("flag", true);'
mklists 'lab lists' "$lists" lists 'set_field("service", "svc"); set_field("dashes", ["-","x"]); set_field("codes", [200, 404]);'

cp hard/messages.jsonl "$tmp/all"
jq -nc '("2026-12-09T14:00:00Z" | fromdateiso8601) as $t
  | def m($id; $minute; $facility): {version:"1.1",host:"h1",short_message:"message \($id)",timestamp:($t + $minute * 60),_facility:$facility,_tid:$id};
  (range(1;6) as $i | m("copied-\($i)"; $i; "copied") + {level:6,_service:"svc"}),
  (range(1;4) as $i | m("array-\($i)"; 10 + $i; "arrays") + {level:6}),
  (range(1;4) as $i | m("half-hidden-\($i)"; 13 + $i; "half-hidden") + {level:6,_service:"svc"}),
  (range(1;3) as $i | m("list-\($i)"; 17 + $i; "lists") + {level:6}),
  (["Error","warning","INFO","emerg","7","strange"] | to_entries[] | m("level-\(.value)"; 20 + .key; "level-text") + {level:.value,_service:"svc"}),
  (("a","b") as $s | m("wide-\($s)"; if $s == "a" then 30 else 31 end; "wide-\($s)") + {level:6,_service:"svc"}
    + ([range(0;9) as $i | range(0;100) as $j | {("_wide_\($s)_long_descriptive_field_\($i)_\($j)"): "v\($j)"}] | add))' >>"$tmp/all"

# ids graylog holds, one per line
stored() {
  gl POST /api/search/aggregate '{"query":"_exists_:tid","timerange":{"type":"absolute","from":"2026-12-09T09:00:00.000Z","to":"2026-12-09T15:00:00.000Z"},"group_by":[{"field":"tid","limit":1000}],"metrics":[{"function":"count"}]}' | jq -r '.datarows[][0]' | sort -u
}
# tids: the _tid of every line on stdin. jq refuses the lone surrogate that one of them holds.
tids() { grep -o '"_tid":"[^"]*"' | cut -d '"' -f 4; }
tids <"$tmp/all" | sort -u >"$tmp/ids"
stored >"$tmp/stored"
comm -23 "$tmp/ids" "$tmp/stored" >"$tmp/missing"
sent=0
# the lines go out as they are: jq would rewrite the characters that make some of them hard.
while IFS= read -r message; do
  if grep -qxF -- "$(tids <<<"$message")" "$tmp/missing"; then
    curl -sf -o /dev/null -X POST "$GELF" --data-binary "$message"
    sent=$((sent + 1))
  fi
done <"$tmp/all"
for ((attempt = 1; attempt <= 60; attempt++)); do
  stored >"$tmp/stored"
  remaining=$(comm -23 "$tmp/ids" "$tmp/stored" | wc -l | tr -d ' ')
  if (( remaining == 0 )); then
    echo "hard: $(wc -l <"$tmp/ids" | tr -d ' ') messages stored, $sent sent now"
    exit 0
  fi
  sleep 1
done
die "graylog is missing $remaining messages after 60 checks"
