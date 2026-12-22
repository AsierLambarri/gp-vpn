#!/usr/bin/env bash
# Split-tunnel, existing-connection keep-alive, & clean DNS teardown wrapper
# around the system vpnc-script. Invoked by gpclient via --script <stub>.
set -u

KEEP_ALIVE_TABLE=51821
KEEP_ALIVE_PREF=10500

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

setup_existing_connection_keepalive() {
    command -v ip >/dev/null 2>&1 || return 0

    local orig_route orig_gw orig_dev orig_src
    orig_route="$(ip -4 route show default 2>/dev/null | grep -vE 'dev (tun|gpd)' | head -n 1 || true)"
    [ -z "$orig_route" ] && return 0

    orig_gw="$(echo "$orig_route" | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}')"
    orig_dev="$(echo "$orig_route" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
    orig_src="$(echo "$orig_route" | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"

    if [ -z "$orig_src" ] && [ -n "$orig_dev" ]; then
        orig_src="$(ip -4 -o addr show dev "$orig_dev" scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}' || true)"
    fi
    [ -z "$orig_dev" ] || [ -z "$orig_src" ] && return 0

    # Replace any stale keep-alive policy rule from a prior crashed session
    ip -4 rule del pref "$KEEP_ALIVE_PREF" 2>/dev/null || true
    ip -4 route flush table "$KEEP_ALIVE_TABLE" 2>/dev/null || true

    # Copy direct LAN subnet routes for the original interface into the keep-alive table
    while IFS= read -r rline; do
        [ -z "$rline" ] && continue
        local net
        net="$(echo "$rline" | awk '{print $1}')"
        [ -n "$net" ] && ip -4 route replace "$net" dev "$orig_dev" src "$orig_src" table "$KEEP_ALIVE_TABLE" 2>/dev/null || true
    done < <(ip -4 route show dev "$orig_dev" proto kernel scope link 2>/dev/null || true)

    # Route already-bound sockets (src == orig_src) out the original Wi-Fi/LAN gateway
    # while new unbound sockets continue to match `main` and use the VPN tunnel.
    if [ -n "$orig_gw" ]; then
        ip -4 route replace default via "$orig_gw" dev "$orig_dev" src "$orig_src" table "$KEEP_ALIVE_TABLE" 2>/dev/null || true
    else
        ip -4 route replace default dev "$orig_dev" src "$orig_src" table "$KEEP_ALIVE_TABLE" 2>/dev/null || true
    fi

    ip -4 rule add from "${orig_src}/32" lookup "$KEEP_ALIVE_TABLE" pref "$KEEP_ALIVE_PREF" 2>/dev/null || true
}

teardown_existing_connection_keepalive() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -4 rule del pref "$KEEP_ALIVE_PREF" 2>/dev/null || true
    ip -4 route flush table "$KEEP_ALIVE_TABLE" 2>/dev/null || true
}

GP_VPN_SPLIT_MODE="0"
GP_VPN_KEEP_EXISTING="1"
GP_VPN_CLEAN_DNS="1"
GP_VPN_SPLIT_SUBNETS=""
GP_VPN_SPLIT_DOMAINS=""

# Safely parse key=value pairs without sourcing arbitrary shell code
if [ -n "${GP_VPN_ENV_FILE:-}" ] && [ -r "$GP_VPN_ENV_FILE" ]; then
    while IFS='=' read -r k v; do
        case "$k" in
            GP_VPN_SPLIT_MODE)    GP_VPN_SPLIT_MODE="$v" ;;
            GP_VPN_KEEP_EXISTING) GP_VPN_KEEP_EXISTING="$v" ;;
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

# Full-tunnel mode: install source-IP policy routing BEFORE vpnc-script replaces
# the default route, so already-open SSH / TCP connections never drop on connect.
if [ "$GP_VPN_SPLIT_MODE" != "1" ] && [ "$GP_VPN_KEEP_EXISTING" = "1" ] && [ "${reason:-}" = "connect" ]; then
    setup_existing_connection_keepalive
fi

# Split-tunnel mode: override CISCO_SPLIT_INC strictly with the user's subnets
if [ "$GP_VPN_SPLIT_MODE" = "1" ] && [ -n "$GP_VPN_SPLIT_SUBNETS" ]; then
    if [ "${reason:-}" = "connect" ] || [ "${reason:-}" = "reconnect" ] || [ "${reason:-}" = "disconnect" ]; then
        if [ -n "${CISCO_SPLIT_INC:-}" ]; then
            idx=0
            while [ "$idx" -lt "$CISCO_SPLIT_INC" ]; do
                unset "CISCO_SPLIT_INC_${idx}_ADDR"
                unset "CISCO_SPLIT_INC_${idx}_MASK"
                unset "CISCO_SPLIT_INC_${idx}_MASKLEN"
                idx=$((idx + 1))
            done
        fi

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
            unset CISCO_SPLIT_DNS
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

# Enforce routing-only (~domain) split DNS on systemd-resolved so non-VPN DNS never hits the tunnel
if [ "$RC" -eq 0 ] && [ "$GP_VPN_SPLIT_MODE" = "1" ] && [ -n "$GP_VPN_SPLIT_DOMAINS" ]; then
    if [ "${reason:-}" = "connect" ] || [ "${reason:-}" = "reconnect" ]; then
        if [ -n "${TUNDEV:-}" ] && command -v resolvectl >/dev/null 2>&1; then
            ROUTING_DOMAINS=()
            for dom in $GP_VPN_SPLIT_DOMAINS; do
                dom="${dom#\~}"
                [ -n "$dom" ] && ROUTING_DOMAINS+=("~${dom}")
            done
            if [ "${#ROUTING_DOMAINS[@]}" -gt 0 ]; then
                resolvectl default-route "$TUNDEV" no >/dev/null 2>&1 || true
                resolvectl domain "$TUNDEV" "${ROUTING_DOMAINS[@]}" >/dev/null 2>&1 || true
            fi
        fi
    fi
fi

# Tear down keep-alive policy rule AFTER real vpnc-script restores the main default route
# so existing Wi-Fi SSH/TCP connections transition back with zero routing gap.
if [ "${reason:-}" = "disconnect" ]; then
    teardown_existing_connection_keepalive
    if [ "$GP_VPN_CLEAN_DNS" = "1" ] && command -v resolvectl >/dev/null 2>&1; then
        if [ -n "${TUNDEV:-}" ]; then
            resolvectl revert "$TUNDEV" >/dev/null 2>&1 || true
        fi
        resolvectl flush-caches >/dev/null 2>&1 || true
    fi
fi

exit "$RC"
