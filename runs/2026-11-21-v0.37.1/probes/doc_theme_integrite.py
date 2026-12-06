"""Intégrité d'un arbre EXTRAIT d'une archive, confronté à l'arbre git d'un commit rendu par l'API GitHub.

Pour chaque entrée `blob` de l'arbre (JSON de `git/trees/<sha>?recursive=1`, non tronqué) : le fichier existe sous
<racine>, et son empreinte git (sha1 de « blob <taille>\\0 » + octets) est celle de l'arbre ; un lien symbolique
(mode 120000) est comparé sur sa CIBLE. Puis l'inverse : tout fichier sous <racine> absent de l'arbre est listé.
Sortie : comptes + écarts nommés ; code 0 = identique, 1 = écart, 2 = pas pu mesurer (arbre tronqué, JSON illisible).

Usage : python3 -I doc_theme_integrite.py <arbre.json> <racine>
"""
import hashlib
import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8")


def empreinte_git(octets):
    return hashlib.sha1(b"blob %d\0" % len(octets) + octets).hexdigest()


def main():
    arbre_json, racine = sys.argv[1], sys.argv[2]
    try:
        d = json.load(open(arbre_json, encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        print("NON MESURÉ — arbre illisible : %s" % e)
        return 2
    if d.get("truncated") is not False:
        print("NON MESURÉ — arbre tronqué ou sans le champ truncated")
        return 2
    attendus = {e["path"]: e for e in d["tree"] if e["type"] == "blob"}
    ecarts = []
    for chemin, e in sorted(attendus.items()):
        p = os.path.join(racine, chemin)
        if e["mode"] == "120000":
            if not os.path.islink(p):
                ecarts.append("LIEN ABSENT %s" % chemin)
                continue
            octets = os.readlink(p).encode("utf-8")
        else:
            if not os.path.isfile(p) or os.path.islink(p):
                ecarts.append("FICHIER ABSENT %s" % chemin)
                continue
            octets = open(p, "rb").read()
        if empreinte_git(octets) != e["sha"]:
            ecarts.append("EMPREINTE DIFFÉRENTE %s" % chemin)
    vus = set()
    for base, dossiers, fichiers in os.walk(racine):
        for f in fichiers:
            rel = os.path.relpath(os.path.join(base, f), racine).replace(os.sep, "/")
            vus.add(rel)
            if rel not in attendus:
                ecarts.append("EN TROP %s" % rel)
    print("arbre : %d blobs attendus · extraits : %d fichiers · écarts : %d" % (len(attendus), len(vus), len(ecarts)))
    for x in ecarts:
        print("  " + x)
    print("VERDICT : %s" % ("IDENTIQUE" if not ecarts else "ÉCART"))
    return 0 if not ecarts else 1


sys.exit(main())
