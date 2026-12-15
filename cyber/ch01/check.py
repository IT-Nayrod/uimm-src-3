#!/usr/bin/env python3
"""Vérification formative, limitée aux preuves et conditions observables."""
import argparse, csv, pathlib, re, subprocess, sys, xml.etree.ElementTree as ET
p=argparse.ArgumentParser()
p.add_argument("tp", choices=["tp1","tp2","tp3"])
p.add_argument("--details", action="store_true")
p.add_argument("--workdir", type=pathlib.Path, default=pathlib.Path.home()/"src-cyber-ch01")
a=p.parse_args()
w=a.workdir/a.tp
checks=[]
def check(label, test, hint):
    try:
        ok=bool(test())
    except (OSError, ValueError, KeyError, ET.ParseError, TypeError, IndexError):
        ok=False
    checks.append(ok)
    print(("[OK] " if ok else "[ECHEC] ")+label)
    if not ok and a.details: print("  Indice : "+hint)
def read(name): return (w/name).read_text(encoding="utf-8", errors="replace")
def rows(name, headers):
    with (w/name).open(encoding="utf-8-sig", newline="") as f:
        r=csv.DictReader(f)
        if not set(headers).issubset(r.fieldnames or []): raise ValueError("colonnes")
        data=list(r)
        if any(None in x or any(v is None for v in x.values()) for x in data): raise ValueError("ligne CSV incomplète ou colonnes supplémentaires")
        return data
def lynis_ids():
    return set(re.findall(r"^(?:warning|suggestion)\[\]=([^|\r\n]+)",read("lynis-report.dat"),re.M))
def audit_rows():
    return rows("audit.csv",["test_id","observation","preuve","reference","risque","action"])
def audit_valid():
    rr=audit_rows()
    return len({r["test_id"] for r in rr})>=3 and all(r["test_id"] in lynis_ids() and all(r[k].strip() for k in ["observation","preuve","reference","risque","action"]) for r in rr)
def parse_scan():
    path=w/"scan.xml"
    if path.stat().st_size>50*1024*1024: raise ValueError("fichier trop volumineux")
    root=ET.parse(path).getroot()
    reports=[r for r in root.iter("report") if r.find("scan_end") is not None and r.find("results") is not None]
    if len(reports)!=1: raise ValueError("rapport unique attendu")
    return reports[0]
def hostset():
    report=parse_scan()
    hosts={x.text.strip() for x in report.findall("./results/result/host") if x.text and x.text.strip()}
    hosts.update(x.text.strip() for x in report.findall("./host/ip") if x.text and x.text.strip())
    hosts.update(x.text.strip() for x in report.findall("./ports/port/host") if x.text and x.text.strip())
    return hosts
def results():
    return {r.get("id"):r for r in parse_scan().findall("./results/result") if r.get("id")}
def scan_review():
    rr=rows("analyse.csv",["result_id","decision","preuve","action"])
    ids=results()
    if not ids: return len(rr)==1 and rr[0]["result_id"]=="AUCUN" and all(rr[0][k].strip() for k in ("decision","preuve","action"))
    return len({r["result_id"] for r in rr})>=min(3,len(ids)) and all(r["result_id"] in ids and r["decision"] in {"confirme","a_verifier","faux_positif"} and r["preuve"].strip() and r["action"].strip() for r in rr)
def cases():
    with (pathlib.Path(__file__).parent/"cases.csv").open(newline="",encoding="utf-8") as f: return {r["id"]:r for r in csv.DictReader(f)}
def plans():
    return rows("plan.csv",["id","priorite","responsable","delai_jours","justification","action","test"])
def priority(r):
    if r["exposition"]=="accessible" and (r["kev"]=="oui" or (float(r["epss"])>=.5 and r["criticite"]=="critique")): return "P1"
    if float(r["cvss"])>=7 or float(r["epss"])>=.2 or r["kev"]=="oui": return "P2"
    return "P3"
def plan_valid():
    rr=plans(); cc=cases()
    return len(rr)==len(cc) and {r["id"] for r in rr}==set(cc) and all(r["priorite"]==priority(cc[r["id"]]) for r in rr)
def deadline_valid():
    limits={"P1":2,"P2":14,"P3":30}
    rr=plans()
    return bool(rr) and all(0<=int(r["delai_jours"])<=limits[r["priorite"]] and all(r[k].strip() for k in ("responsable","justification","action","test")) for r in rr)
def live_http():
    import urllib.request
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open("http://192.168.20.20:8080/", timeout=3) as resp: return resp.status==200 and b"SRC-CH01" in resp.read(4096)
    except OSError: return False
if a.tp=="tp1":
    check("Rapport Lynis : indice présent",lambda: bool(re.search(r"^hardening_index=(?:100|[0-9]{1,2})\s*$",read("lynis-report.dat"),re.M)),"Partie 2 : exporter le rapport .dat complet après l'audit.")
    check("Inventaire : adresses, sockets et versions",lambda: all(x in read("inventaire.txt") for x in ("192.168.20.20","8080","Ubuntu")),"Partie 1 : conserver les résultats de ip, ss et /etc/os-release.")
    check("Trois constats issus du rapport, avec preuves et actions",audit_valid,"Partie 3 : vérifier les identifiants de tests et les six colonnes CSV.")
    check("Service témoin réellement joignable",live_http,"Vérifier setup.sh et le réseau interne ; ne pas ouvrir le réseau physique.")
elif a.tp=="tp2":
    check("Scan terminé : début et fin enregistrés",lambda: all((parse_scan().findtext(x) or "").strip() for x in ("scan_start","scan_end")),"Partie 2 : exporter le rapport XML natif complet après la fin du scan.")
    check("Périmètre du rapport : cible interne unique",lambda: hostset()=={"192.168.20.20"},"Partie 1 : vérifier la cible et l'inclusion des hôtes dans l'export.")
    check("Analyse des résultats reliée à leurs identifiants",scan_review,"Partie 3 : relier trois résultats (ou tous si moins de trois) au XML, sinon documenter AUCUN.")
    check("Service témoin toujours joignable",live_http,"Vérifier la cible, pas seulement la présence du rapport.")
else:
    check("Six cas classés selon la politique de remédiation",plan_valid,"Partie 2 : appliquer les conditions P1, puis P2, puis P3 ; une ligne par ID.")
    check("Délais compatibles et plan de validation renseigné",deadline_valid,"Partie 3 : vérifier SLA, responsables, preuves, actions et tests.")
    check("Note de contexte et limites rédigée",lambda: len(read("synthese.md").strip())>=150,"Partie 4 : expliciter limites CVSS/EPSS, exposition, et stratégie de vérification.")
print(f"Score automatique : {sum(checks)}/{len(checks)}")
print("VALIDATION AUTOMATIQUE — contrôle humain des preuves requis" if all(checks) else "À corriger avant validation")
sys.exit(0 if all(checks) else 1)
