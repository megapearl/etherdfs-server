#!/bin/sh

INTERFACE=${INTERFACE:-vlan2}

is_on() { [ "$1" = "1" ] || [ "$1" = "true" ]; }

echo "=== EtherDFS Docker Entrypoint ==="

# Prevent crash if directory is missing
if [ ! -d "/data" ]; then
    echo "Warning: /data directory does not exist. Creating it now..."
    mkdir -p /data
fi

echo "Available network interfaces in the container/host:"
ip link show | grep -E '^[0-9]+:' | awk -F: '{print $2}' | tr -d ' '

echo ""
echo "Attempting to use interface: $INTERFACE"

# Check if interface exists
if ! ip link show "$INTERFACE" > /dev/null 2>&1; then
    echo "--------------------------------------------------------"
    echo "ERROR: Network interface '$INTERFACE' was not found!"
    echo "Please set the INTERFACE environment variable in your"
    echo "docker-compose.yml or TrueNAS app settings to match"
    echo "one of the available interfaces listed above."
    echo "--------------------------------------------------------"
    echo "Sleeping for 60 seconds to prevent rapid crash loops..."
    sleep 60
    exit 1
fi

echo "Starting ethersrv on interface $INTERFACE..."

# Remove the stale lock file of a previous unclean shutdown. Without this
# ethersrv crash-loops after a power outage.
if [ -f /var/run/ethersrv.lock ]; then
    echo "Removing stale lock file /var/run/ethersrv.lock"
    rm -f /var/run/ethersrv.lock
fi

# Build up the argument list
set -- -f

if [ -n "$VOLUME_LABEL" ]; then
    echo "Using custom volume label: $VOLUME_LABEL"
    set -- "$@" -v "$VOLUME_LABEL"
fi

if [ -n "$ALLOWED_MAC" ]; then
    echo "Applying MAC ACL Whitelist (-m): $ALLOWED_MAC"
    set -- "$@" -m "$ALLOWED_MAC"
fi

if is_on "$ETHERDFS_LOWERCASE"; then
    echo "Enabling Auto-Lowercasing (-l)"
    set -- "$@" -l
fi

if is_on "$ETHERDFS_DEBUG"; then
    echo "Enabling runtime debug logging (-d)"
    set -- "$@" -d
fi

if is_on "$ETHERDFS_READONLY"; then
    echo "Enabling Museum Mode: Read-Only (-r)"
    set -- "$@" -r
fi

if [ -n "$ETHERDFS_DELAY" ] && [ "$ETHERDFS_DELAY" -gt 0 ] 2>/dev/null; then
    echo "Applying artificial network delay of ${ETHERDFS_DELAY}ms (-s)"
    set -- "$@" -s "$ETHERDFS_DELAY"
fi

exec ethersrv "$@" "$INTERFACE" /data
