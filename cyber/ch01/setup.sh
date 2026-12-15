#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "--lab" && $EUID -eq 0 ]] || { echo "Usage sur VM isolée : sudo bash setup.sh --lab"; exit 2; }
systemd-detect-virt --vm --quiet || { echo "VM requise"; exit 2; }
ip -4 -o addr show | grep -q ' 192\.168\.20\.20/24 ' || { echo "Configurer l'IP interne 192.168.20.20/24"; exit 2; }
if ip -4 route show default | grep -q .; then echo "Retirer le NAT et toute route par défaut avant de lancer le lab."; exit 2; fi
dir=/var/lib/src-ch01-demo
install -d -m 755 "$dir"
printf '%s\n' 'SRC-CH01 — page de test autorisée, aucune donnée réelle.' > "$dir/index.html"
chmod 644 "$dir/index.html"
if ! systemctl is-active --quiet src-ch01-demo.service; then
 systemd-run --unit=src-ch01-demo --property=DynamicUser=yes --property=NoNewPrivileges=yes --property=ProtectSystem=strict /usr/bin/python3 -m http.server 8080 --bind 192.168.20.20 --directory "$dir"
fi
for i in {1..10}; do if curl --noproxy '*' -fsS --max-time 2 http://192.168.20.20:8080/ | grep -q SRC-CH01; then echo "Service de test disponible"; exit 0; fi; sleep 1; done
echo "Service indisponible : journalctl -u src-ch01-demo.service"; exit 1
