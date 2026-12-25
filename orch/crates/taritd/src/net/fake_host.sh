#!/bin/sh
# Stands in for ip, nft, sysctl, tc and conntrack in the network tests. It
# keeps TAPs, rules and flows under $TARIT_FAKE_HOST, applies an nft
# transaction completely or not at all, and refuses what the real tools refuse:
# missing devices and stale handles. A command that contains a line of
# $TARIT_FAKE_HOST/fail fails before it changes anything; the first nft
# transaction that contains a line of $TARIT_FAKE_HOST/late fails afterwards.
D=$TARIT_FAKE_HOST
tool=${0##*/}
input=
[ "$tool $*" != 'nft -f -' ] || input=$(cat)
entry="$tool $*"
[ -z "$input" ] || entry="$entry
$input"
printf '%s\n' "$entry" >> "$D/log"

fail() {
  echo "$1" >&2
  exit 1
}
if [ -s "$D/fail" ] && printf '%s\n' "$entry" | grep -F -q -f "$D/fail"; then
  fail 'simulated failure'
fi
# The shell creates the lock file itself, and only if there is none. Not mkdir:
# that of uutils coreutils (Ubuntu 26.04) also succeeds when another process
# makes the directory at the same moment.
lock() {
  until (set -C; : > "$D/lock") 2>/dev/null; do sleep 0.01; done
  trap 'rm "$D/lock"' EXIT
}

# The rule set is one file: "H" the last handle, then "T" tables, "C" chains
# and "R" rules, each followed by the family, table and chain it belongs to.
# With `script` this prints the rule set the script leads to, or fails; with
# `list` it prints what nft lists for that table or chain.
rules() {
  taps=
  for tap in "$D"/taps/*; do taps="$taps ${tap##*/} "; done
  awk -v state="$D/rules" -v taps="$taps" -v list="$1" '
    function fail(message) { print message > "/dev/stderr"; failed = 1; exit 1 }
    function text(line, words) {
      while (words-- > 0) sub(/^[^ ]+ */, "", line)
      return line
    }
    function print_table(table, prefix, i, name) {
      print "table " table " { # handle 1"
      for (i = 1; i <= count; i++) {
        if (index(chains[i] " ", prefix " ") != 1) continue
        name = chains[i]; sub(/.* /, "", name)
        print "\tchain " name " { # handle 1\n" head[chains[i]] "\n" body[chains[i]] "\t}"
      }
      print "}"
    }
    BEGIN {
      while ((getline line < state) > 0) {
        split(line, w, " ")
        key = w[2] " " w[3] " " w[4]
        if (w[1] == "H") handle = w[2]
        if (w[1] == "T") tables[w[2] " " w[3]] = 1
        if (w[1] == "C") { chains[++count] = key; head[key] = text(line, 4) }
        if (w[1] == "R") body[key] = body[key] text(line, 4) "\n"
      }
      if (list == "ruleset") {
        for (table in tables) print_table(table, table)
        exit
      }
      if (list != "") {
        split(list, w, " ")
        if (!(w[1] " " w[2] in tables) || (w[3] != "" && !(list in head)))
          fail("Error: No such file or directory")
        print_table(w[1] " " w[2], list)
        exit
      }
    }
    { verb = $1 " " $2; table = $3 " " $4; key = table " " $5 }
    NF == 0 || verb == "add chain" && $3 == "ip" { next }
    verb == "add table" { tables[table] = 1; next }
    !(table in tables) { fail("No such file or directory") }
    verb == "delete table" {
      delete tables[table]
      for (i = 1; i <= count; i++)
        if (index(chains[i], table " ") == 1) { delete head[chains[i]]; delete body[chains[i]] }
      next
    }
    verb == "add chain" {
      if (!(key in head)) { chains[++count] = key; head[key] = "" }
      if (!index($0, " device ")) next
      device = $0; sub(/.* device /, "", device); sub(/ .*/, "", device)
      if (!index(taps, " " device " ")) fail("no device " device)
      head[key] = "type filter hook ingress device \"" device "\" priority filter; policy drop;"
      next
    }
    !(key in head) { fail("No such file or directory") }
    verb == "flush chain" { body[key] = ""; next }
    verb == "delete chain" { delete head[key]; delete body[key]; next }
    verb == "add rule" { body[key] = body[key] text($0, 5) " # handle " ++handle "\n"; next }
    verb == "insert rule" { body[key] = text($0, 5) " # handle " ++handle "\n" body[key]; next }
    verb == "delete rule" {
      n = split(body[key], lines, "\n"); kept = ""; found = 0
      for (i = 1; i < n; i++) {
        if (lines[i] ~ (" # handle " $7 "$")) found = 1
        else kept = kept lines[i] "\n"
      }
      if (!found) fail("No such file or directory")
      body[key] = kept
      next
    }
    { fail("unexpected nft line: " $0) }
    END {
      if (failed || list != "") exit failed
      print "H " handle
      for (table in tables) print "T " table
      for (i = 1; i <= count; i++) {
        key = chains[i]
        if (!(key in head)) continue
        print "C " key " " head[key]
        n = split(body[key], lines, "\n")
        for (k = 1; k < n; k++) print "R " key " " lines[k]
        delete head[key]
      }
    }
  '
}

transaction() {
  lock
  printf '%s\n' "$1" | rules '' > "$D/next" || exit 1
  mv "$D/next" "$D/rules"
  if [ -s "$D/late" ] && printf '%s\n' "$entry" | grep -F -q -f "$D/late"; then
    rm "$D/late"
    fail 'simulated interruption'
  fi
}

nft_tool() {
  case "$*" in
    '-f -') transaction "$input" ;;
    'list tables netdev')
      lock
      sed -n 's/^T netdev /table netdev /p' "$D/rules" ;;
    '-a list ruleset')
      lock
      rules ruleset < /dev/null || exit 1 ;;
    '-a list table '* | '-a list chain '*)
      lock
      shift 3
      rules "$*" < /dev/null || exit 1 ;;
    '-j list chain ip taritd_nat '*)
      case "$6" in
        post) kind='"type":"nat","hook":"postrouting","prio":100' ;;
        vm_egress) kind='"type":"filter","hook":"forward","prio":0' ;;
        *) kind='"type":"filter","hook":"input","prio":0' ;;
      esac
      echo "{\"nftables\":[{\"chain\":{\"family\":\"ip\",\"table\":\"taritd_nat\",\"name\":\"$6\",$kind,\"policy\":\"accept\"}}]}" ;;
    *) transaction "$*" ;;
  esac
}

ip_tool() {
  case "$*" in
    'route get 8.8.8.8') echo '8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2' ;;
    'tuntap add dev '*)
      [ ! -e "$D/taps/$4" ] || fail 'Device or resource busy'
      echo down > "$D/taps/$4" ;;
    'link set '*)
      [ -e "$D/taps/$3" ] || fail "Cannot find device \"$3\""
      echo "$4" > "$D/taps/$3" ;;
    'link del '*)
      lock
      rm "$D/taps/$3" || fail "Cannot find device \"$3\""
      # Linux 6.8 keeps the base chain without its device.
      sed "/^C netdev /s/ device \"$3\"//" "$D/rules" > "$D/next"
      mv "$D/next" "$D/rules" ;;
    'link show dev '*)
      [ -e "$D/taps/$4" ] || fail "Device \"$4\" does not exist." ;;
    '-j link show dev '*)
      [ -e "$D/taps/$5" ] || fail "Device \"$5\" does not exist."
      echo "[{\"ifname\":\"$5\"}]" ;;
    '-j link show')
      printf '[{"ifname":"operator0"}'
      for tap in "$D"/taps/*; do
        [ ! -e "$tap" ] || [ "${tap##*/}" = "$(cat "$D/unlisted" 2>/dev/null)" ] ||
          printf ',{"ifname":"%s"}' "${tap##*/}"
      done
      echo ']' ;;
    '-o link show')
      for tap in "$D"/taps/*; do
        [ ! -e "$tap" ] || echo "7: ${tap##*/}: <BROADCAST,UP> mtu 1500"
      done ;;
    '-j -d addr show')
      separator='['
      for tap in "$D"/taps/*; do
        [ -e "$tap" ] || continue
        name=${tap##*/}
        read -r state < "$tap"
        address=$(cat "$D/addresses/$name" 2>/dev/null || echo none/0)
        printf '%s{"ifname":"%s","flags":["%s"],"linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}},"addr_info":[{"local":"%s","prefixlen":%s}]}' \
          "$separator" "$name" "$(echo "$state" | tr a-z A-Z)" "${address%/*}" "${address#*/}"
        separator=,
      done
      [ "$separator" = , ] || printf '['
      echo ']' ;;
    'addr add '* | 'addr replace '*) echo "$3" > "$D/addresses/$5" ;;
    'addr '*) ;;
    *) fail "unexpected ip command: $*" ;;
  esac
}

conntrack_tool() {
  case "$(cat "$D/conntrack" 2>/dev/null)" in
    timeout) exec sleep 10 ;;
    overflow)
      i=0
      while [ "$i" -lt 2048 ]; do
        echo 'diagnostic diagnostic diagnostic' >&2
        i=$((i + 1))
      done
      exit 1 ;;
    failure) fail 'conntrack: Operation not permitted' ;;
  esac
  case "$1" in
    -L) cat "$D/flows" ;;
    -D)
      # The four addresses of a flow, in the order of the selectors.
      case "$6" in
        --orig-src) field=1 ;;
        --orig-dst) field=2 ;;
        --reply-src) field=3 ;;
        --reply-dst) field=4 ;;
        *) fail "unexpected selector $6" ;;
      esac
      lock
      before=$(wc -l < "$D/flows")
      awk -v field="$field" -v address="$7" '{
        n = 0; hit = 0
        for (i = 1; i <= NF; i++) if ($i ~ /^(src|dst)=/) { n++; if (n == field && substr($i, 5) == address) hit = 1 }
        if (!hit) print
      }' "$D/flows" > "$D/kept"
      mv "$D/kept" "$D/flows"
      gone=$((before - $(wc -l < "$D/flows")))
      echo "conntrack v1.4.8 (conntrack-tools): $gone flow entries have been deleted." >&2
      [ "$gone" -gt 0 ] || exit 1 ;;
  esac
}

case "$tool" in
  nft) nft_tool "$@" ;;
  ip) ip_tool "$@" ;;
  conntrack) conntrack_tool "$@" ;;
  tc) [ "$1 $2" != 'qdisc show' ] || echo 'qdisc noqueue 0: root refcnt 2' ;;
  sysctl)
    case "$*" in
      '-qn '*disable_ipv6 | '-qn '*rp_filter) echo 1 ;;
      '-qn '*) echo 0 ;;
      -*) ;;
      *)
        for setting; do
          case "$setting" in
            *disable_ipv6 | *rp_filter) echo "$setting = 1" ;;
            *) echo "$setting = 0" ;;
          esac
        done ;;
    esac ;;
esac
