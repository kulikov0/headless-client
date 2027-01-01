#!/bin/bash
set -euo pipefail

out=$1
timeout_secs=$2
shift 2

roles=()
declare -A commands
for spec in "$@"; do
  name=${spec%%=*}
  roles+=("$name")
  commands[$name]=${spec#*=}
done

if [ ${#roles[@]} -eq 0 ]; then
  echo "capture: no roles given" >&2
  exit 1
fi

mkdir -p "$out" /stand/keylog
rm -f /stand/keylog/*.log

nameservers=$(grep '^nameserver' /etc/resolv.conf | grep -v ' 127\.' || true)
[ -n "$nameservers" ] || nameservers="nameserver 1.1.1.1"

declare -A addresses
subnet=0
for role in "${roles[@]}"; do
  subnet=$((subnet + 1))
  gateway="10.201.$subnet.1"
  address="10.201.$subnet.2"
  addresses[$role]=$address

  ip netns add "$role"
  ip link add "veth-$role" type veth peer name "peer-$role"
  ip link set "peer-$role" netns "$role"
  ip addr add "$gateway/30" dev "veth-$role"
  ip link set "veth-$role" up
  ip netns exec "$role" ip link set "peer-$role" name eth0
  ip netns exec "$role" ip link set lo up
  ip netns exec "$role" ip addr add "$address/30" dev eth0
  ip netns exec "$role" ip link set eth0 up
  ip netns exec "$role" ip route add default via "$gateway"
  iptables -t nat -A POSTROUTING -s "$address/32" -j MASQUERADE

  mkdir -p "/etc/netns/$role"
  printf '%s\n' "$nameservers" > "/etc/netns/$role/resolv.conf"
done

teardown() {
  set +e
  for role in "${roles[@]}"; do
    iptables -t nat -D POSTROUTING -s "${addresses[$role]}/32" -j MASQUERADE 2>/dev/null
    ip netns delete "$role" 2>/dev/null
    rm -rf "/etc/netns/$role"
  done
}
trap teardown EXIT

captures=()
for role in "${roles[@]}"; do
  tcpdump -i "veth-$role" -s 0 -U -w "$out/$role.pcap" >/dev/null 2>"$out/$role.tcpdump.log" &
  captures+=("$!")
  ip netns exec "$role" tcpdump -i lo -s 0 -U -w "$out/$role.loopback.pcap" >/dev/null 2>"$out/$role.loopback.tcpdump.log" &
  captures+=("$!")
done
sleep 1

# A job started with & has SIGINT ignored, and bash and Go keep it so.
runners=()
for role in "${roles[@]}"; do
  SSLKEYLOGFILE="/stand/keylog/$role.log" \
    setsid env --default-signal=INT ip netns exec "$role" bash -lc "${commands[$role]}" >"$out/$role.stdout.log" 2>&1 &
  runners+=("$!")
done

running() {
  for pid in "${runners[@]}"; do
    kill -0 -- "-$pid" 2>/dev/null && return 0
  done
  return 1
}

stopping=0
# Chrome answers INT with AttemptExit, which a beforeunload dialog holds open,
# and TERM with SessionEnding, which skips it. Each process gets one signal per
# step: Chrome dies on a second one.
stop() {
  [ "$stopping" -eq 0 ] || return 0
  stopping=1
  for signal in INT TERM KILL; do
    [ "$signal" = INT ] || echo "capture: roles still running, sending $signal" >&2
    for pid in "${runners[@]}"; do
      kill "-$signal" -- "-$pid" 2>/dev/null || true
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      running || return 0
      sleep 1
    done
  done
}
trap 'stop' TERM INT

if [ "$timeout_secs" -gt 0 ]; then
  for _ in $(seq 1 "$timeout_secs"); do
    running || break
    sleep 1
  done
  stop
fi

# A trapped signal interrupts wait while the role still runs.
for pid in "${runners[@]}"; do
  while kill -0 "$pid" 2>/dev/null; do
    wait "$pid" || true
  done
done

sleep 1
for pid in "${captures[@]}"; do
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
done

for role in "${roles[@]}"; do
  touch "/stand/keylog/$role.log"
  cp "/stand/keylog/$role.log" "$out/$role.keys"
done

roles_json={}
for role in "${roles[@]}"; do
  roles_json=$(jq --arg name "$role" --arg address "${addresses[$role]}" --arg command "${commands[$role]}" \
    '.[$name] = {address: $address, command: $command}' <<<"$roles_json")
done

jq -n \
  --arg capturedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg browser "$(google-chrome --version)" \
  --arg browserPackage "$(dpkg-query -W -f='${Package} ${Version}' google-chrome-stable)" \
  --arg tshark "$(tshark --version | head -1)" \
  --arg tcpdump "$(tcpdump --version 2>&1 | head -1)" \
  --arg kernel "$(uname -sr)" \
  --argjson roles "$roles_json" \
  '{$capturedAt, $browser, $browserPackage, $tshark, $tcpdump, $kernel, $roles}' \
  > "$out/manifest.json"
