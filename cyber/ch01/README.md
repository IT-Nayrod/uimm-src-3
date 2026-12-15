# Cyber — Chapitre 1 : audit et risques
Nouveau parcours indépendant des TP historiques. Exclusivement dans un laboratoire autorisé, sans interface en pont.
VM cible Ubuntu Server 24.04 LTS : 192.168.20.20/24 sur réseau interne VirtualBox SRC-IT. VM Greenbone : 192.168.20.10/24 (préparée par le formateur). Aucun routage vers le réseau physique. NAT temporaire pour les téléchargements, à retirer avant les scans. Le scanner ne doit viser que 192.168.20.20.
## Installation cible
Inspecter les scripts avant exécution. Depuis ce dossier, sur la VM cible : sudo bash install.sh --lab puis sudo bash setup.sh --lab. Le second script lance un service HTTP de test sans données sensibles sur l'IP interne, sans modifier SSH ni désactiver le pare-feu. Arrêt : sudo systemctl stop src-ch01-demo.service.
## Livrables
Créer ~/src-cyber-ch01/{tp1,tp2,tp3}. Voir Notion pour les schémas CSV. Valider depuis ce dossier : bash check.sh tp1 (ou tp2, tp3). Ajouter --details pour les indices. Les vérifications sont automatiques sur les artefacts et certains états réels ; elles ne certifient pas la qualité de l'analyse humaine ni l'authenticité des preuves.
Le jeu cases.csv est fictif et daté de la séance, ne représente pas des CVE ni des scores réels. Ne pas mettre les rapports contenant des données sensibles dans un dépôt public.
Documentation : https://cisofy.com/documentation/lynis/get-started/ ; https://greenbone.github.io/docs/latest/22.4/container/ ; https://www.first.org/cvss/ ; https://www.first.org/epss/ ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog
