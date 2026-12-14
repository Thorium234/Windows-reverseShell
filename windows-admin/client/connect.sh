#!/usr/bin/env bash
# Connect to a Windows machine over OpenSSH from Linux or macOS.
#
# Usage:
#   ./connect.sh -h 192.168.1.20 -u Admin -k ~/.ssh/id_ed25519
#   ./connect.sh -h 192.168.1.20 -u Admin -p 2222 -k ~/.ssh/id_ed25519
#   ./connect.sh -h 192.168.1.20 -u Admin -c "Get-Service sshd"

set -euo pipefail

HOST=""
USER_NAME=""
PORT=22
KEY=""
COMMAND=""
KNOWN_HOSTS="${HOME}/.ssh/known_hosts"

usage() {
    cat <<'EOF'
Usage: connect.sh -h HOST -u USER [options]

  -h HOST    Host name or IP address of the Windows machine (required)
  -u USER    Windows user name (required)
  -p PORT    SSH port (default: 22)
  -k FILE    Private key file (default: ssh agent or default key)
  -c CMD     Run one command and exit
  -H FILE    known_hosts file (default: ~/.ssh/known_hosts)
  -?         Show this help
EOF
    exit "${1:-0}"
}

while getopts ":h:u:p:k:c:H:?" opt; do
    case "$opt" in
        h) HOST="$OPTARG" ;;
        u) USER_NAME="$OPTARG" ;;
        p) PORT="$OPTARG" ;;
        k) KEY="$OPTARG" ;;
        c) COMMAND="$OPTARG" ;;
        H) KNOWN_HOSTS="$OPTARG" ;;
        ?) usage 0 ;;
        *) usage 1 ;;
    esac
done

if [[ -z "$HOST" || -z "$USER_NAME" ]]; then
    echo "Error: -h HOST and -u USER are required." >&2
    usage 1
fi

if ! command -v ssh >/dev/null 2>&1; then
    echo "Error: ssh client not found. Install OpenSSH client first." >&2
    exit 1
fi

prev_umask="$(umask)"
umask 077
mkdir -p "$(dirname "$KNOWN_HOSTS")"
touch "$KNOWN_HOSTS"
umask "$prev_umask"

ARGS=(
    -p "$PORT"
    -o "UserKnownHostsFile=$KNOWN_HOSTS"
    -o "ServerAliveInterval=30"
    -o "ServerAliveCountMax=3"
    -o "ConnectTimeout=10"
)

if [[ -n "$KEY" ]]; then
    if [[ ! -f "$KEY" ]]; then
        echo "Error: key file not found: $KEY" >&2
        exit 1
    fi
    ARGS+=(-i "$KEY" -o "IdentitiesOnly=yes" -o "PreferredAuthentications=publickey")
fi

if [[ "${ACCEPT_NEW_HOST_KEY:-0}" == "1" ]]; then
    ARGS+=(-o "StrictHostKeyChecking=accept-new")
else
    ARGS+=(-o "StrictHostKeyChecking=yes")
    if ! ssh-keygen -F "$HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
        echo "The host key of $HOST is not in $KNOWN_HOSTS yet." >&2
        echo "1. Get the fingerprint on the Windows machine:" >&2
        echo "     ssh-keygen -lf C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub" >&2
        echo "2. Run this script again with ACCEPT_NEW_HOST_KEY=1 to save the key." >&2
        exit 2
    fi
fi

TARGET="${USER_NAME}@${HOST}"

if [[ -n "$COMMAND" ]]; then
    exec ssh "${ARGS[@]}" "$TARGET" "$COMMAND"
else
    exec ssh "${ARGS[@]}" "$TARGET"
fi
