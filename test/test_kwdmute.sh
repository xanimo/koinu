#!/usr/bin/env bash
# A node that is connected and not answering must cost one request, not every one.
#
# kwd asks every configured node for headers at the start of every outpoint
# request, each with the timeout it was dialled with, and a node that answered
# nothing was neither dropped nor remembered. So a kwd given a second node for a
# second opinion stopped answering inside anyone's budget whenever either node
# hung: 15.3 seconds per request measured here, with the right answer every time,
# where payment-channel allows its backend three.
#
# SIGSTOP is the shape that matters. A killed node has its connections refused at
# once and costs nothing, which is the control below; a stopped one leaves them
# open and acknowledged by its kernel and never reads them, which is also what a
# stalled disk and a suspended machine look like from outside.
#
# Needs a node that serves compact filters. Skips when dogecoind is absent, so
# make check stays hermetic. Its ports are found rather than assumed, for the
# reason test_scan.sh says.
set -eu
cd "$(dirname "$0")/.."

command -v dogecoind >/dev/null 2>&1 || { echo "kwdmute skipped: no dogecoind"; exit 0; }
command -v dogecoin-cli >/dev/null 2>&1 || { echo "kwdmute skipped: no dogecoin-cli"; exit 0; }
dogecoind -help 2>/dev/null | grep -q blockfilterindex \
    || { echo "kwdmute skipped: this dogecoind serves no compact filters"; exit 0; }

port_free() { ! (exec 3<>/dev/tcp/127.0.0.1/"$1") 2>/dev/null; }
P2P=""
for p in $(seq 18944 4 19040); do
    if port_free "$p" && port_free "$((p + 1))" && port_free "$((p + 2))" && port_free "$((p + 3))"; then
        P2P=$p; break
    fi
done
[ -n "$P2P" ] || { echo "FAIL: no free port quad in 18944-19040" >&2; exit 1; }
RPCA=$((P2P + 1)); P2PB=$((P2P + 2)); RPCB=$((P2P + 3))

DA=$(mktemp -d); DB=$(mktemp -d)
CA="dogecoin-cli -regtest -rpcport=$RPCA -datadir=$DA"
CB="dogecoin-cli -regtest -rpcport=$RPCB -datadir=$DB"
PIDB=""
cleanup() {
    pkill -x kwd 2>/dev/null || true
    [ -n "$PIDB" ] && kill -CONT "$PIDB" 2>/dev/null
    $CA stop >/dev/null 2>&1 || true
    $CB stop >/dev/null 2>&1 || true
    sleep 1
    rm -rf "$DA" "$DB"
}
trap cleanup EXIT INT TERM

for d in "$DA:$P2P:$RPCA" "$DB:$P2PB:$RPCB"; do
    dir=${d%%:*}; rest=${d#*:}; pp=${rest%%:*}; rp=${rest##*:}
    dogecoind -regtest -datadir="$dir" -port=$pp -rpcport=$rp \
        -blockfilterindex=1 -peerblockfilters=1 -addnode=127.0.0.1:$P2P -daemon >/dev/null 2>&1 \
        || { echo "FAIL: dogecoind would not start on $pp" >&2; exit 1; }
done
for _ in $(seq 1 25); do $CA getblockcount >/dev/null 2>&1 && $CB getblockcount >/dev/null 2>&1 && break; sleep 1; done
$CA getblockcount >/dev/null 2>&1 || { echo "FAIL: node A never came up" >&2; exit 1; }
$CB getblockcount >/dev/null 2>&1 || { echo "FAIL: node B never came up" >&2; exit 1; }

MINE=$($CA getnewaddress)
$CA generatetoaddress 110 "$MINE" >/dev/null
ADDR=$($CA getnewaddress)
$CA sendtoaddress "$ADDR" 10 >/dev/null
$CA generatetoaddress 6 "$MINE" >/dev/null
H=$($CA getblockcount)
# Both nodes must hold the chain the answer comes from, or this measures a node
# that is behind rather than one that is silent.
for _ in $(seq 1 40); do [ "$($CB getblockcount 2>/dev/null)" = "$H" ] && break; sleep 1; done
[ "$($CB getblockcount)" = "$H" ] || { echo "FAIL: node B did not reach height $H" >&2; exit 1; }

# The node is asked which output is the payment rather than it being guessed from
# the raw transaction, for the reason test_kwdsettle.sh gives.
TX=$($CA listunspent 1 9999999 "[\"$ADDR\"]" | grep -o '"txid": *"[0-9a-f]*"' | head -1 | grep -o '[0-9a-f]\{64\}')
VOUT=$($CA listunspent 1 9999999 "[\"$ADDR\"]" | grep -o '"vout": *[0-9]*' | head -1 | grep -o '[0-9]*$')
[ -n "$TX" ] && [ -n "$VOUT" ] || { echo "FAIL: no utxo for $ADDR" >&2; exit 1; }

./kwd --regtest --node 127.0.0.1:$P2P --node 127.0.0.1:$P2PB --socket "$DA/kwd.sock" \
      --headers "$DA/h.kwh" --filters "$DA/f.cf" > "$DA/kwd.log" 2>&1 &
for _ in $(seq 1 40); do grep -q "ready" "$DA/kwd.log" 2>/dev/null && break; sleep 1; done
grep -q "ready" "$DA/kwd.log" || { echo "FAIL: kwd never became ready" >&2
                                   sed 's/^/    /' "$DA/kwd.log" >&2; exit 1; }

# Milliseconds for one outpoint question, which is the request that needs peers.
ask_ms() {
    local a b
    a=$(date +%s%N)
    ./kw --regtest outpoint --watch "$ADDR" --outpoint "$TX:$VOUT" \
         --since 100 --daemon "$DA/kwd.sock" >"$DA/ans" 2>&1 || true
    b=$(date +%s%N)
    echo $(( (b - a) / 1000000 ))
}
answered() { grep -q unspent "$DA/ans"; }

for _ in $(seq 1 15); do ask_ms >/dev/null; answered && break; sleep 1; done
answered || { echo "FAIL: the outpoint was not found with both nodes answering: $(cat "$DA/ans")" >&2; exit 1; }
WARM=$(ask_ms)
answered || { echo "FAIL: the outpoint was lost with both nodes answering" >&2; exit 1; }
[ "$WARM" -lt 3000 ] || { echo "FAIL: ${WARM}ms with both nodes answering" >&2; exit 1; }

# Stopped, not killed: the connection stays open and nothing on it is read.
PIDB=$(head -1 "$DB/regtest/dogecoind.pid" 2>/dev/null || pgrep -f "rpcport=$RPCB" | head -1)
[ -n "$PIDB" ] || { echo "FAIL: could not find node B's pid" >&2; exit 1; }
kill -STOP "$PIDB" || { echo "FAIL: could not stop node B" >&2; exit 1; }

# The first question is the one that discovers it, and pays the timeout. What
# must not happen is paying it again on the next one, which is what every
# request did before the drop.
FIRST=$(ask_ms)
answered || { echo "FAIL: no answer while node B was stopped: $(cat "$DA/ans")" >&2; exit 1; }
SECOND=$(ask_ms)
answered || { echo "FAIL: no answer on the second question while node B was stopped" >&2; exit 1; }
THIRD=$(ask_ms)
answered || { echo "FAIL: no answer on the third question while node B was stopped" >&2; exit 1; }
for v in "$SECOND" "$THIRD"; do
    [ "$v" -lt 3000 ] || { echo "FAIL: ${v}ms for a question after the stopped node was found, \
which is over payment-channel's three seconds" >&2; exit 1; }
done

# And it comes back. The idle loop dials it again, which has to leave the answers
# alone: a redial that cost a request its budget would trade one stall for another.
kill -CONT "$PIDB"
PIDB=""
sleep 3
BACK=$(ask_ms)
answered || { echo "FAIL: no answer after node B was resumed" >&2; exit 1; }
[ "$BACK" -lt 3000 ] || { echo "FAIL: ${BACK}ms after node B was resumed" >&2; exit 1; }

# And it comes back while kwd is being asked. The redial was gated on the idle
# poll timing out, which is two seconds with nobody asking and no byte from any
# peer, so a kwd asked something every second never got its node back at all: 89
# questions over 90 seconds and no redial. bob asks kwd once for every caller
# whose opening parses, funded or not, so anyone who can reach his port could
# hold it there.
#
# From a fresh drop: the question above that answered cleared the backoff, and a
# node that has already failed several dials is deliberately tried less often,
# which would otherwise be read here as never trying at all.
PIDB=$(head -1 "$DB/regtest/dogecoind.pid" 2>/dev/null || pgrep -f "rpcport=$RPCB" | head -1)
[ -n "$PIDB" ] || { echo "FAIL: could not find node B's pid for the busy case" >&2; exit 1; }
kill -STOP "$PIDB"
ask_ms >/dev/null                      # the question that finds it and drops it
kill -CONT "$PIDB"
PIDB=""
BEFORE=$(grep -c "connected to 127.0.0.1:$P2PB" "$DA/kwd.log" || true)
# Asked once a second throughout, so no tick is ever quiet. KWD_REDIAL_EVERY_MS
# is 30s at the first failure, so 70 leaves room without being a sleep.
END=$(( $(date +%s) + 70 ))
ASKED=0
while [ "$(date +%s)" -lt "$END" ]; do
    ask_ms >/dev/null
    ASKED=$((ASKED + 1))
    sleep 1
done
AFTER=$(grep -c "connected to 127.0.0.1:$P2PB" "$DA/kwd.log" || true)
[ "$AFTER" -gt "$BEFORE" ] \
    || { echo "FAIL: $ASKED questions over 70s and the dropped node was never dialled again, \
so a kwd that is being asked never recovers its second node" >&2; exit 1; }

echo "kwdmute ok: ${WARM}ms with both nodes answering, ${FIRST}ms for the question that"
echo "  finds one stopped, then ${SECOND}ms and ${THIRD}ms, and ${BACK}ms once it is back;"
echo "  dialled again during $ASKED questions in 70s, with no idle tick to do it on"
