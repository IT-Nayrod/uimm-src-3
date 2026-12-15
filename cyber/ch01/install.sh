#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "--lab" && $EUID -eq 0 ]] || { echo "Usage sur VM isolée : sudo bash install.sh --lab"; exit 2; }
systemd-detect-virt --vm --quiet || { echo "VM requise. Arrêt."; exit 2; }
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || { echo "Ubuntu 24.04 LTS requis"; exit 2; }
apt-get update
apt-get install -y lynis python3 curl iproute2 ca-certificates
lynis show version
echo "Installation terminée. Retirer le NAT après téléchargement."
