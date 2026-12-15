#!/bin/sh
# Render and optionally apply the agent-host egress policy.
#
#   GATEWAY_IP=10.0.0.10 GATEWAY_PORT=8443 sh apply.sh          # dry run
#   GATEWAY_IP=10.0.0.10 GATEWAY_PORT=8443 APPLY=1 sh apply.sh  # apply
#
# Optional: DNS_IP (defaults to GATEWAY_IP), ADMIN_CIDR (no SSH rule if empty).
# The dry run prints the rendered ruleset to stdout and changes nothing.

set -eu

: "${GATEWAY_IP:?set GATEWAY_IP to the gateway address the agent may reach}"
GATEWAY_PORT=${GATEWAY_PORT:-8443}
DNS_IP=${DNS_IP:-$GATEWAY_IP}
ADMIN_CIDR=${ADMIN_CIDR:-}
APPLY=${APPLY:-0}

case "$GATEWAY_PORT" in
    ''|*[!0-9]*) echo "GATEWAY_PORT must be numeric" >&2; exit 2 ;;
esac

have_nft=0
if command -v nft >/dev/null 2>&1; then have_nft=1; fi
if [ "$have_nft" -eq 0 ] && [ "$APPLY" = "1" ]; then
    echo "nft not installed (apt-get install nftables)" >&2
    exit 2
fi

dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
rendered=$(mktemp)
trap 'rm -f "$rendered"' EXIT

awk -v gw="$GATEWAY_IP" -v port="$GATEWAY_PORT" -v dns="$DNS_IP" -v admin="$ADMIN_CIDR" '
    admin == "" && index($0, "__ADMIN_CIDR__") { next }
    {
        gsub(/__GATEWAY_IP__/, gw)
        gsub(/__GATEWAY_PORT__/, port)
        gsub(/__DNS_IP__/, dns)
        gsub(/__ADMIN_CIDR__/, admin)
        print
    }
' "$dir/agent-egress.nft" > "$rendered"

# A ruleset that fails to parse must never be applied.
if [ "$have_nft" -eq 0 ]; then
    echo "note: nft not installed; rendered without syntax validation" >&2
elif [ "$(id -u)" -eq 0 ]; then
    nft -c -f "$rendered"
else
    # Without CAP_NET_ADMIN the check itself is refused; say so rather than
    # pretending the ruleset was validated.
    nft -c -f "$rendered" || echo "note: nft check needs root; only a dry render was produced" >&2
fi

if [ "$APPLY" != "1" ]; then
    cat "$rendered"
    echo "dry run: pass APPLY=1 as root to install" >&2
    exit 0
fi

[ "$(id -u)" -eq 0 ] || { echo "APPLY=1 requires root" >&2; exit 2; }

# Replace, do not append: nft refuses a duplicate table name.
nft delete table inet aeg_egress 2>/dev/null || true
nft -f "$rendered"

echo "applied; rollback with: nft delete table inet aeg_egress" >&2
nft list table inet aeg_egress >&2
