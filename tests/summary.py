# SPDX-License-Identifier: BSD-2-Clause
"""Generate a compact French text report, using unrounded paired times."""

import csv
from pathlib import Path
from statistics import median

root = Path(__file__).resolve().parents[1] / "results"
with (root / "SMBXFS-BUILD32-BUILD33.csv").open() as source:
    rows = list(csv.DictReader(source))
# Per OS and dialect there are 18 directional rates and one cycle.
# Use integer microsecond totals for ratios before display rounding.
assert len(rows) == 76
for r in rows:
    a, b = (int(r[f"BUILD{w}_us"]) for w in (32, 33))
    # For fixed work, rate is inversely proportional to elapsed time.
    # Duration changes retain the opposite ratio for the cycle table.
    r["gain"] = 100 * (a / b - 1)
    r["time_gain"] = 100 * (b / a - 1)
    r["label"] = (
        "64 Kio"
        if int(r["bytes_per_file"]) == 65536
        else str(int(r["bytes_per_file"]) // 1048576) + " Mio"
    )
    if r["test"] == "parallel":
        r["label"] = r["processes"] + " proc."
    r["dir"] = "lecture" if r["op"] == "read" else "écriture"


def fmt(n):
    return f"{float(n):.2f}".replace(".", ",")


def percent(n):
    return f"{n:+.1f} %".replace(".", ",").replace("-", "−")


# Keep full-cycle latency out of the group of throughput variations.
def rates(items):
    return [r for r in items if r["test"] != "cycle"]


print("# SMBXFS BUILD32 → BUILD33 · FreeBSD amd64")
print()
print(
    "Deux paires de VM QEMU TCG exécutées successivement sur un hôte partagé, une "
    "paire à la fois. Trois passages par BUILD sur chaque système. Les colonnes de "
    "variation utilisent les temps médians avant arrondi. Le gain de groupe est la "
    "médiane des variations de débit de chaque cas. Les cycles complets sont analysés "
    "séparément."
)
print()
print("| Système | Série | Débits en hausse | Variation médiane |")
print("|---|---|---:|---:|")
for os in ("14.5", "15.2", "Ensemble"):
    group = [r for r in rates(rows) if os in ("Ensemble", r["FreeBSD"])]
    for suite, title in [
        ("size", "Tailles"),
        ("parallel", "Concurrence"),
        ("both", "Total"),
    ]:
        changes = [r["gain"] for r in group if suite in ("both", r["test"])]
        print(
            f"| {os} | {title} | {sum(g > 0 for g in changes)}/{len(changes)} | "
            f"{percent(median(changes))} |"
        )
print()
print("## Cycle complet de 64 Kio")
print()
print(
    "Temps en millisecondes par fichier avec création, écriture, fsync, fermeture, "
    "réouverture, lecture, fermeture et suppression. Une durée plus faible est "
    "préférable."
)
print()
print("| FreeBSD | SMB | BUILD32 | BUILD33 | Temps |")
print("|---|---|---:|---:|---:|")
for r in rows:
    if r["test"] == "cycle":
        print(
            f"| {r['FreeBSD']} | {r['SMB']} | {fmt(r['BUILD32_cycle_ms'])} | "
            f"{fmt(r['BUILD33_cycle_ms'])} | {percent(r['time_gain'])} |"
        )
print()
print("## Débits en Mo/s")
print()
print(
    "Les transferts par taille et par nombre de processus excluent les ouvertures et "
    "les fermetures locales. Chaque processus de la série parallèle transfère un "
    "fichier distinct de 1 Mio. Les écritures incluent fsync."
)
for os in ("14.5", "15.2"):
    for dialect in ("2.1", "3.1.1"):
        print(f"\n### FreeBSD {os} · SMB {dialect}\n")
        items = [r for r in rates(rows) if r["FreeBSD"] == os and r["SMB"] == dialect]
        print(
            "| Cas | Lecture 32 | Lecture 33 | Écart | Écriture 32 | Écriture 33 | "
            "Écart |"
        )
        print("|---|---:|---:|---:|---:|---:|---:|")
        for label in dict.fromkeys(r["label"] for r in items):
            fields = [label]
            for op in ("read", "write_fsync"):
                (item,) = [r for r in items if r["label"] == label and r["op"] == op]
                fields.extend(
                    [
                        fmt(item["BUILD32_MB_s"]),
                        fmt(item["BUILD33_MB_s"]),
                        percent(item["gain"]),
                    ]
                )
            print("| " + " | ".join(fields) + " |")
print()
print("## Baisses observées")
print()
if not any(r["gain"] < 0 for r in rates(rows)):
    print("Aucune baisse de débit mesurée.")
for r in sorted(rates(rows), key=lambda x: x["gain"]):
    if r["gain"] < 0:
        print(
            f"- FreeBSD {r['FreeBSD']} · SMB {r['SMB']} · {r['label']} · {r['dir']} · "
            f"{percent(r['gain'])}"
        )
print()
print(
    "Comparer les trois temps bruts dans le CSV avant de conclure sur une baisse. La "
    "dispersion des mesures dépend de la charge de l’hôte et de l’émulation. Les "
    "cartes réseau physiques et les serveurs Windows ne sont pas couverts."
)


# The diagnostic files are optional. A header alone means that the
# corresponding generator could not establish comparable observations.
def diagnostic_rows(name, expected):
    path = root / name
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if rows and len(rows) != expected:
        raise ValueError(f"Incomplete {name}")
    return rows


# Twelve values per build cover two guests, two dialects and three
# runs. Skip fields that are unavailable on either side.
def diagnostic(records, field, label):
    values = []
    for build in ("32", "33"):
        samples = [int(r[field]) for r in records if r["BUILD"] == build and r.get(field)]
        if len(samples) != 12:
            return
        values.append(median(samples))
    a, b = values
    diff = percent(100 * (b / a - 1)) if a else "—"
    print(f"| {label} | {fmt(a)} | {fmt(b)} | {diff} |")


details = diagnostic_rows("counters.csv", 24)
server = diagnostic_rows("server_counts.csv", 72)
if details or server:
    print("\n## Activité pendant les transferts\n")
    print(
        "Médianes de douze relevés par BUILD, un par système, dialecte et passage. "
        "Ces variations ne sont pas des gains de débit."
    )
    if details:
        print(
            "Les commutations couvrent les attentes de réponse du multiplexeur. "
            "Le décompte des allocations de transfert exclut les mbufs de la pile TCP "
            "et OpenCrypto."
        )
    if server:
        print(
            "Les ouvertures et fermetures relevées par Samba ont été rapprochées par "
            "nom de fichier."
        )
    print("\n| Compteur | BUILD32 | BUILD33 | Écart |")
    print("|---|---:|---:|---:|")
    for field, label in [
        ("wait_switches", "Commutations volontaires"),
        ("io_allocs", "Allocations de transfert"),
        ("tx_busy", "Prises de verrou en contention"),
    ]:
        diagnostic(details, field, label)
    for series, label in [
        ("size", "Ouvertures par taille, échauffement inclus"),
        ("parallel", "Ouvertures en concurrence"),
        ("cycle", "Ouvertures des cycles complets"),
    ]:
        diagnostic([r for r in server if r["test"] == series], "opens", label)

# The extra experiment has three builds and a different repetition
# schedule. Do not mix it into the main throughput medians.
control = diagnostic_rows("four.csv", 12)
if control:
    print("\n## Contrôle SMB 2.1 signé à quatre processus\n")
    print(
        "Quatre fichiers de 1 Mio sur le même montage. Débit agrégé en Mo/s calculé à "
        "partir du temps médian de douze passages par BUILD, avec six ordres et deux "
        "répétitions par montage. Les gains sont calculés avant arrondi. Le décompte "
        "compare les durées des passages de même rang au BUILD32.\n"
    )
    print(
        "| FreeBSD | Opération | BUILD31 | BUILD32 | BUILD33 | 33 / 32 | 33 / 31 | Plus "
        "rapide que 32 |"
    )
    print("|---|---|---:|---:|---:|---:|---:|---:|")
    for os in ("14.5", "15.2"):
        for op, label in [("write_fsync", "Écriture + fsync"), ("read", "Lecture")]:
            data = {
                r["BUILD"]: r for r in control if r["FreeBSD"] == os and r["op"] == op
            }
            durations = [float(data[w]["median_us"]) for w in ("31", "32", "33")]
            rates = [fmt(4194304 / x) for x in durations]
            g32, g31 = [percent(100 * (x / durations[2] - 1)) for x in durations[1::-1]]
            wins = data["33"]["wins_vs_32"]
            print("| " + " | ".join([os, label, *rates, g32, g31, wins + "/12"]) + " |")
if details:
    print("\n## Chemins de transfert du BUILD33\n")
    print(
        "Médianes des variations de compteurs par passage, trois passages par système "
        "et dialecte. La série inclut les échauffements et les cycles. Les volumes "
        "concernent les chemins directs. La réception SMB3 conserve son tampon de "
        "déchiffrement.\n"
    )
    print(
        "| Système | SMB | Envoi par mbufs en Mio | Réception par mbufs en Mio | "
        "Trames composées | Avec SET_INFO | Replis |"
    )
    print("|---|---|---:|---:|---:|---:|---:|")
    for os in ("14.5", "15.2"):
        for d in ("2.1", "3.1.1"):
            chosen = [
                r
                for r in details
                if (r["FreeBSD"], r["SMB"], r["BUILD"]) == (os, d, "33")
            ]
            assert len(chosen) == 3
            vals = [
                median(int(r[k]) for r in chosen)
                for k in (
                    "mbuf_tx_kib",
                    "mbuf_rx_kib",
                    "compounds",
                    "compound_sets",
                    "compound_fallbacks",
                )
            ]
            print(
                "| "
                + " | ".join(
                    [
                        os,
                        d,
                        fmt(vals[0] / 1024),
                        fmt(vals[1] / 1024),
                        *map(str, vals[2:]),
                    ]
                )
                + " |"
            )
