#!/bin/sh
# iptables/ip6tables equivalent of webcheck-egress.nft, for hosts that manage their firewall with iptables.
# Rules go into Docker's DOCKER-USER chain (evaluated before Docker's own forwarding rules and kept across Docker
# restarts) plus INPUT. Idempotent: re-running replaces WebCheck's chains.
#
#   sudo deploy/egress/apply-iptables.sh            # apply
#   sudo deploy/egress/apply-iptables.sh --remove   # remove
#
# Environment: BRIDGE (default wc-egress0), HOOK_CHAIN (default DOCKER-USER; FORWARD on a host without Docker),
# WEB_PORTS (default 80,443), INTERNAL_TARGETS_V4 / INTERNAL_TARGETS_V6 (space-separated CIDRs of approved
# internal targets, default none), DNS_RESOLVERS_V4 / DNS_RESOLVERS_V6 (default none).
set -eu

BRIDGE=${BRIDGE:-wc-egress0}
HOOK_CHAIN=${HOOK_CHAIN:-DOCKER-USER}
WEB_PORTS=${WEB_PORTS:-80,443}
CHAIN=WEBCHECK-EGRESS
INCHAIN=WEBCHECK-EGRESS-IN

BLOCKED_V4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4"
BLOCKED_V6="::/127 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/32 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 ff00::/8"

setup() {   # setup IPT BLOCKED INTERNAL RESOLVERS
    ipt=$1 blocked=$2 internal=$3 resolvers=$4
    $ipt -w -N "$HOOK_CHAIN" 2>/dev/null || true
    while $ipt -w -D "$HOOK_CHAIN" -i "$BRIDGE" -j "$CHAIN" 2>/dev/null; do :; done
    while $ipt -w -D INPUT -i "$BRIDGE" -j "$INCHAIN" 2>/dev/null; do :; done
    for c in "$CHAIN" "$INCHAIN"; do $ipt -w -F "$c" 2>/dev/null || $ipt -w -N "$c"; done
    [ "${REMOVE:-0}" = 1 ] && { $ipt -w -X "$CHAIN"; $ipt -w -X "$INCHAIN"; return; }

    $ipt -w -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for net in $internal; do $ipt -w -A "$CHAIN" -d "$net" -p tcp -m multiport --dports "$WEB_PORTS" -j RETURN; done
    for r in $resolvers; do
        $ipt -w -A "$CHAIN" -d "$r" -p udp --dport 53 -j RETURN
        $ipt -w -A "$CHAIN" -d "$r" -p tcp --dport 53 -j RETURN
    done
    for net in $blocked; do $ipt -w -A "$CHAIN" -d "$net" -j DROP; done
    $ipt -w -A "$CHAIN" -p tcp -m multiport --dports "$WEB_PORTS" -j RETURN
    $ipt -w -A "$CHAIN" -j DROP
    $ipt -w -I "$HOOK_CHAIN" 1 -i "$BRIDGE" -j "$CHAIN"

    $ipt -w -A "$INCHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    $ipt -w -A "$INCHAIN" -j DROP
    $ipt -w -I INPUT 1 -i "$BRIDGE" -j "$INCHAIN"
}

[ "${1:-}" = "--remove" ] && REMOVE=1
setup iptables "$BLOCKED_V4" "${INTERNAL_TARGETS_V4:-}" "${DNS_RESOLVERS_V4:-}"
if command -v ip6tables >/dev/null 2>&1; then
    setup ip6tables "$BLOCKED_V6" "${INTERNAL_TARGETS_V6:-}" "${DNS_RESOLVERS_V6:-}"
fi
if [ "${REMOVE:-0}" = 1 ]; then what=removed; else what=applied; fi
echo "webcheck egress rules $what for $BRIDGE (hook: $HOOK_CHAIN)"
