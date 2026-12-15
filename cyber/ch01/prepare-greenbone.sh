#!/usr/bin/env bash
# À exécuter uniquement sur la VM scanner dédiée (Ubuntu 24.04 Desktop).
set -euo pipefail
[[ "${1:-}" == "--lab" ]] || { echo "Usage : bash prepare-greenbone.sh --lab download|start|status"; exit 2; }
systemd-detect-virt --vm --quiet || { echo "VM dédiée requise"; exit 2; }
ip -4 -o addr show | grep -q ' 192\.168\.20\.10/24 ' || { echo "Configurer l'IP interne scanner 192.168.20.10/24"; exit 2; }
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || { echo "Ubuntu 24.04 requis"; exit 2; }
command -v curl >/dev/null || { echo "Installer curl et ca-certificates"; exit 2; }
docker compose version >/dev/null || { echo "Installer Docker Engine et Compose V2 selon la documentation officielle"; exit 2; }
docker info >/dev/null || { echo "Accès au moteur Docker requis sur cette VM de labo"; exit 2; }
dir="$HOME/greenbone-community-edition"
mkdir -p "$dir"
file="$dir/compose.yaml"
case "${2:-}" in
 download)
   if [[ ! -f "$file" ]]; then
     tmp="$(mktemp "$dir/.compose.XXXXXX")"; trap 'rm -f "$tmp"' EXIT
     curl --proto '=https' -fLsS https://greenbone.github.io/docs/latest/_static/compose.yaml -o "$tmp"
     mv "$tmp" "$file"
   fi
   sha256sum "$file"
   echo "Inspecter le Compose et ses ports (GSA sur 127.0.0.1 uniquement), puis lancer --lab start."
   ;;
 start)
   [[ -f "$file" ]] || { echo "Exécuter --lab download et inspecter le fichier"; exit 2; }
   docker compose -f "$file" config --quiet
   docker compose -f "$file" pull
   docker compose -f "$file" up -d
   docker compose -f "$file" ps
   echo "Changer immédiatement le mot de passe admin selon la documentation officielle. Attendre la fin des feeds. Ouvrir https://127.0.0.1 depuis la VM scanner. Couper NAT avant tout scan et ne cibler que 192.168.20.20."
   ;;
 status)
   docker compose -f "$file" ps
   echo "Vérifier aussi les feeds et la disponibilité du scanner dans GSA."
   ;;
 *) echo "Usage : bash prepare-greenbone.sh --lab download|start|status"; exit 2;;
esac
