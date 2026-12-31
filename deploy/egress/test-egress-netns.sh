#!/bin/sh
# Functional test of the egress rules in throw-away network namespaces (touches nothing of the host's own
# network): worker --[wc-egress0]-- router (rules loaded here) -- "internet" (listeners on test addresses).
#
#   sudo deploy/egress/test-egress-netns.sh nft        # deploy/egress/webcheck-egress.nft
#   sudo deploy/egress/test-egress-netns.sh iptables   # deploy/egress/apply-iptables.sh (HOOK_CHAIN=FORWARD)
#   sudo deploy/egress/test-egress-netns.sh none       # baseline without rules: must report FAIL lines
#
# Needs root, iproute2, nft or iptables, python3. Exit status 0 only if every expectation holds.
set -eu
MODE=${1:-nft}
HERE=$(cd "$(dirname "$0")" && pwd)
W=wcx-worker R=wcx-router N=wcx-net
PUBLIC4=93.184.215.14 PUBLIC6=2606:2800:21f:cb07::1

cleanup() {
    for ns in $W $R $N; do ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del $ns 2>/dev/null || true; done
}
trap cleanup EXIT
cleanup
for ns in $W $R $N; do ip netns add $ns; ip -n $ns link set lo up; done

ip link add wc-egress0 netns $R type veth peer name eth0 netns $W
ip link add uplink netns $R type veth peer name eth0 netns $N
ip -n $W addr add 172.31.250.2/24 dev eth0
ip -n $R addr add 172.31.250.1/24 dev wc-egress0
ip -n $R addr add 10.255.0.1/30 dev uplink
ip -n $N addr add 10.255.0.2/30 dev eth0
for ns_if in "$W eth0" "$R wc-egress0" "$R uplink" "$N eth0"; do set -- $ns_if; ip -n $1 link set $2 up; done
ip -n $W route add default via 172.31.250.1
ip -n $N route add default via 10.255.0.1
ip netns exec $R sysctl -qw net.ipv4.ip_forward=1
V6=1                                    # IPv6 checks only where the kernel has IPv6
if ip -n $W -6 addr add fd77::2/64 dev eth0 nodad 2>/dev/null; then
    ip -n $R -6 addr add fd77::1/64 dev wc-egress0 nodad; ip -n $R -6 addr add fd78::1/64 dev uplink nodad
    ip -n $N -6 addr add fd78::2/64 dev eth0 nodad
    ip -n $W -6 route add default via fd77::1; ip -n $N -6 route add default via fd78::1
    ip netns exec $R sysctl -qw net.ipv6.conf.all.forwarding=1
else
    V6=0; echo "note: no IPv6 in this kernel: IPv6 expectations skipped"
fi
# the target addresses live on the "internet" namespace's loopback (no dummy module needed)
for a in $PUBLIC4/32 10.9.9.9/32 192.168.7.7/32 169.254.169.254/32 100.64.1.1/32 172.20.0.5/32; do
    ip -n $N addr add $a dev lo
    ip -n $R route add $a via 10.255.0.2
done
[ $V6 = 1 ] && for a in $PUBLIC6/128 fd12::1/128; do
    ip -n $N -6 addr add $a dev lo nodad
    ip -n $R -6 route add $a via fd78::2
done

# listeners on 80, 443, 8080 (TCP) in the "internet", and port 22 on the router itself
ip netns exec $N python3 - <<'PY' &
import socket, threading
def serve(port):
    try:
        s = socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", port))
    except OSError:
        s = socket.socket(); s.bind(("0.0.0.0", port))
    s.listen()
    while True:
        c, _ = s.accept(); c.sendall(b"ok\n"); c.close()
for p in (80, 443, 8080):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
PY
ip netns exec $R python3 -c "
import socket; s=socket.socket(); s.bind(('0.0.0.0',22)); s.listen()
while True: c,_=s.accept(); c.sendall(b'ok'); c.close()" &
sleep 1

case "$MODE" in
    nft) ip netns exec $R nft -f "$HERE/webcheck-egress.nft" ;;
    iptables) ip netns exec $R env HOOK_CHAIN=FORWARD "$HERE/apply-iptables.sh" ;;
    none) echo "baseline: no rules loaded (expect FAIL lines: proves the probes can see the difference)" ;;
    *) echo "usage: $0 nft|iptables|none" >&2; exit 2 ;;
esac

fail=0
probe() {   # probe EXPECT HOST PORT
    if ip netns exec $W python3 -c "
import socket, sys
try:
    socket.create_connection(('$2', $3), timeout=2).close()
except OSError:
    sys.exit(1)"; then got=open; else got=blocked; fi
    if [ "$got" = "$1" ]; then echo "ok    $2:$3 $got"; else echo "FAIL  $2:$3 $got (expected $1)"; fail=1; fi
}
probe open    $PUBLIC4 80
probe open    $PUBLIC4 443
probe blocked $PUBLIC4 8080
probe blocked 10.9.9.9 443
probe blocked 192.168.7.7 80
probe blocked 172.20.0.5 443
probe blocked 169.254.169.254 80
probe blocked 100.64.1.1 443
probe blocked 172.31.250.1 22
if [ $V6 = 1 ]; then
    probe open    $PUBLIC6 443
    probe blocked $PUBLIC6 8080
    probe blocked fd12::1 443
fi
[ $fail = 0 ] && echo "egress rules ($MODE): all expectations hold" || echo "egress rules ($MODE): FAILED"
exit $fail
