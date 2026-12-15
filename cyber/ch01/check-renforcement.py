#!/usr/bin/env python3
"""Contrôle du renforcement : preuve avant/après et test HTTP réel."""
import argparse, pathlib, re, sys, urllib.request
p=argparse.ArgumentParser()
p.add_argument("--details",action="store_true")
p.add_argument("--workdir",type=pathlib.Path,default=pathlib.Path.home()/"src-cyber-ch01"/"renforcement")
a=p.parse_args()
w=a.workdir
results=[]
def read(name): return (w/name).read_text(encoding="utf-8",errors="replace")
def ids(name):
    return set(re.findall(r"^(?:warning|suggestion)\[\]=([^|\r\n]+)",read(name),re.M))
def chosen(): return read("test_id.txt").strip()
def report_ok(name):
    return bool(re.search(r"^hardening_index=(?:100|[0-9]{1,2})\s*$",read(name),re.M))
def after_ok():
    return report_ok("avant.dat") and report_ok("apres.dat") and bool(chosen()) and chosen() in ids("avant.dat") and chosen() not in ids("apres.dat") and read("avant.dat") != read("apres.dat")
def http():
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open("http://192.168.20.20:8080/",timeout=3) as r:
        return r.status==200 and b"SRC-CH01" in r.read(4096)
def check(label,test,hint):
    try: ok=bool(test())
    except (OSError,ValueError,TypeError): ok=False
    results.append(ok)
    print(("[OK] " if ok else "[ECHEC] ")+label)
    if a.details and not ok: print("  Indice : "+hint)
check("Deux rapports Lynis et constat choisi disparu après correction",after_ok,"Exporter avant.dat et apres.dat sans les modifier ; inscrire un identifiant présent avant dans test_id.txt.")
check("Service HTTP témoin toujours joignable",http,"Contrôler le service témoin et le réseau interne sans désactiver les protections.")
check("Preuves, modification et retour arrière documentés",lambda:len(read("verification.md").strip())>=150,"Rédiger verification.md : preuve, action, contrôle ciblé, non-régression, retour arrière et risque résiduel.")
print(f"Score automatique : {sum(results)}/{len(results)}")
print("VALIDATION AUTOMATIQUE — revue humaine du contrôle ciblé et des rapports requise" if all(results) else "À corriger")
sys.exit(0 if all(results) else 1)
