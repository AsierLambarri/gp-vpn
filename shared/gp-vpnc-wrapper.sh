#!/usr/bin/env bash
# Split-tunnel & clean DNS teardown wrapper around the system vpnc-script.
# Invoked by gpclient via --script <stub> with GP_VPN_ENV_FILE set.
set -u

find_system_vpnc_script() {
    for candidate in \
        /usr/libexec/gpclient/vpnc-script \
        /etc/vpnc/vpnc-script \
        /usr/share/vpnc-scripts/vpnc-script \
        /usr/libexec/vpnc-script; do
        if [ -x "$candidate" ]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

prefix_to_netmask() {
    local prefix="$1"
    local mask=$(( 0xffffffff ^ ((1 << (32 - prefix)) - 1) ))
    if [ "$prefix" -eq 0 ]; then
        mask=0
    fi
    printf "%d.%d.%d.%d" \
        $(((mask >> 24) & 255)) \
        $(((mask >> 16) & 255)) \
        $(((mask >> 8) & 255)) \
        $((mask & 255))
}

GP_VPN_SPLIT_MODE="0"
GP_VPN_CLEAN_DNS="1"
GP_VPN_SPLIT_SUBNETS=""
GP_VPN_SPLIT_DOMAINS=""

# Safely parse key=value pairs without sourcing arbitrary shell code
if [ -n "${GP_VPN_ENV_FILE:-}" ] && [ -r "$GP_VPN_ENV_FILE" ]; then
    while IFS='=' read -r k v; do
        case "$k" in
            GP_VPN_SPLIT_MODE)    GP_VPN_SPLIT_MODE="$v" ;;
            GP_VPN_CLEAN_DNS)     GP_VPN_CLEAN_DNS="$v" ;;
            GP_VPN_SPLIT_SUBNETS) GP_VPN_SPLIT_SUBNETS="$v" ;;
            GP_VPN_SPLIT_DOMAINS) GP_VPN_SPLIT_DOMAINS="$v" ;;
        esac
    done < "$GP_VPN_ENV_FILE"
fi

REAL_SCRIPT="$(find_system_vpnc_script || true)"
if [ -z "$REAL_SCRIPT" ]; then
    echo "gp-vpnc-wrapper: Could not locate system vpnc-script" >&2
    exit 1
fi

# Apply split-tunnel overrides before delegating to the real vpnc-script
if [ "$GP_VPN_SPLIT_MODE" = "1" ] && [ -n "$GP_VPN_SPLIT_SUBNETS" ]; then
    if [ "${reason:-}" = "connect" ] || [ "${reason:-}" = "reconnect" ] || [ "${reason:-}" = "disconnect" ]; then
        # Clear any existing server-pushed split/full-tunnel routes
        if [ -n "${CISCO_SPLIT_INC:-}" ]; then
            idx=0
            while [ "$idx" -lt "$CISCO_SPLIT_INC" ]; do
                unset "CISCO_SPLIT_INC_${idx}_ADDR"
                unset "CISCO_SPLIT_INC_${idx}_MASK"
                unset "CISCO_SPLIT_INC_${idx}_MASKLEN"
                idx=$((idx + 1))
            done
        fi

        # Populate CISCO_SPLIT_INC strictly with the user's configured VPN subnets
        # so the default Wi-Fi/LAN route (0.0.0.0/0) is NEVER replaced or interrupted.
        count=0
        IFS=',' read -r -a SUBNET_ARR <<< "$GP_VPN_SPLIT_SUBNETS"
        for entry in "${SUBNET_ARR[@]}"; do
            entry="${entry// /}"
            [ -z "$entry" ] && continue
            if [[ "$entry" =~ ^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/([0-9]+)$ ]]; then
                addr="${BASH_REMATCH[1]}"
                plen="${BASH_REMATCH[2]}"
                if [ "$plen" -ge 1 ] && [ "$plen" -le 32 ]; then
                    mask="$(prefix_to_netmask "$plen")"
                    export "CISCO_SPLIT_INC_${count}_ADDR=$addr"
                    export "CISCO_SPLIT_INC_${count}_MASK=$mask"
                    export "CISCO_SPLIT_INC_${count}_MASKLEN=$plen"
                    count=$((count + 1))
                fi
            fi
        done

        if [ "$count" -gt 0 ]; then
            export CISCO_SPLIT_INC="$count"
            # Prevent IPv6 default route takeover in IPv4 split-tunnel mode
            unset INTERNAL_IP6_ADDRESS INTERNAL_IP6_NETMASK CISCO_IPV6_SPLIT_INC
            # Scope DNS strictly to split domains so normal internet DNS stays on Wi-Fi
            if [ -n "$GP_VPN_SPLIT_DOMAINS" ]; then
                export CISCO_DEF_DOMAIN="$GP_VPN_SPLIT_DOMAINS"
            else
                unset INTERNAL_IP4_DNS INTERNAL_IP6_DNS CISCO_DEF_DOMAIN
            fi
        fi
    fi
fi

"$REAL_SCRIPT" "$@"
RC=$?

# Instant clean DNS recovery on disconnect (prevents 3-10s DNS stalls after VPN stops)
if [ "${reason:-}" = "disconnect" ] && [ "$GP_VPN_CLEAN_DNS" = "1" ]; then
    if command -v resolvectl >/dev/null 2>&1; then
        if [ -n "${TUNDEV:-}" ]; then
            resolvectl revert "$TUNDEV" >/dev/null 2>&1 || true
        fi
        resolvectl flush-caches >/dev/null 2>&1 || true
    fi
fi

exit "$RC"
