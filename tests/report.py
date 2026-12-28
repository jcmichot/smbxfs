# SPDX-License-Identifier: BSD-2-Clause
"""Generate a self-contained, printable report from the comparison CSV."""

import csv
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1] / "results"
NAME = "SMBXFS-BUILD32-BUILD33"
OPERATIONS = {"read": "Lecture", "write_fsync": "Écriture + fsync"}
HEAD = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SMBXFS · BUILD32 et BUILD33 · FreeBSD amd64</title>
<style>
*{box-sizing:border-box}
:root{--ink:#152c43;--muted:#465b71;--old:#526f90;--new:#007569;--bad:#a13619;--line:#d5dfe6}
body{margin:0 auto;max-width:1020px;padding:24px;color:var(--ink);background:#f1f5f8;
     font:16px/1.45 system-ui,sans-serif;font-variant-numeric:tabular-nums}
header{background:#102e47;color:white;padding:24px 28px;border-radius:16px}
header small{letter-spacing:.13em;color:#96e6db;font-weight:650}
h1{font-size:clamp(23px,5vw,36px);line-height:1.2;margin:8px 0}
h2,h3,p{margin:0}h2{font-size:21px}h3{font-size:18px}
nav{display:flex;flex-wrap:wrap;gap:14px;margin:17px 0}label{flex:1;font-size:14px;font-weight:650}
select{background:white;border:1px solid #879eb4;border-radius:8px;color:inherit;
       width:100%;margin-top:5px;padding:10px;font:16px system-ui}
select:focus-visible,summary:focus-visible{outline:3px solid #11756e;outline-offset:3px}
section>h2{margin:20px 0 12px}
article,footer{margin:14px 0;border-radius:14px;border:1px solid var(--line);background:white;padding:18px 22px}
p,footer{color:var(--muted);font-size:15px}p{margin-top:5px}
header p{color:#d8e6f4}
aside{font-size:15px;border-left:4px solid var(--new);padding:4px 14px}
.legend{display:flex;align-items:center;gap:18px;font-size:14px;font-weight:650}
.legend span:before{content:"";display:inline-block;width:16px;height:10px;background:var(--old);margin-right:6px}
.legend span+span:before{background:var(--new)}
table{width:100%;border-collapse:collapse;font-size:16px;margin-top:8px}
th,td{text-align:right;border-bottom:1px solid #e0e7ed;padding:9px 5px}
thead th{color:var(--muted);font-size:14px;font-weight:600}
tr>*:first-child{text-align:left;white-space:nowrap}tbody tr:last-child>*{border-bottom:0}
.bars{width:44%;text-align:left;padding-left:22px}
.bars i{display:block;height:8px;border-radius:0 2px 2px 0;margin:3px 0;background:var(--old)}
.bars i+i{background:var(--new)}
.gain,.loss,.flat{font-weight:700;white-space:nowrap}
.gain{color:var(--new)}.loss{color:var(--bad)}
.activity th:first-child{white-space:normal;text-align:left}.activity{overflow-x:auto}
.cycle{border-top:4px solid var(--new)}
.cycle td{font-size:19px}
.four{border:2px solid #335d89;overflow-x:auto}
.four h3{color:#254c75}
.four .metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:14px 0}
.four .metrics div{background:#edf4fa;border-radius:8px;padding:12px}
.four .metrics span{display:block;color:#36526e;font-weight:600;font-size:14px}
.four .metrics strong{font-size:clamp(20px,4vw,27px);line-height:1.55}
.four .metrics div:first-child{box-shadow:inset 4px 0 #335d89}
.four .latest{background:#edf4fa;font-weight:700}
.jump{display:inline-block;margin:0 0 12px;color:#234e7c;font-size:15px;font-weight:650}
details{margin-top:8px;border-top:1px solid var(--line);padding-top:10px}
summary{cursor:pointer;color:var(--muted);font-size:14px;font-weight:650}
details td,details th{font-size:14px;padding:5px}
footer h2{color:var(--ink);font-size:17px}footer p+p{margin-top:10px}
@media(max-width:640px){
 body{padding:10px}header,article,footer{padding:14px}nav{gap:9px}
 label{min-width:120px}h2{font-size:18px}h3{font-size:17px}
 .bars{width:22%;padding-left:6px}th,td,thead th,details td,details th{font-size:13px;padding:7px 3px}
 .cycle td{font-size:15px}aside,p{font-size:14px}
}
@media(max-width:440px){
 .bars{display:none}.legend{display:none}
 details td,details th{font-size:11px}
 .four .metrics div{padding:9px}.four .metrics span{font-size:12px}
 .four td,.four th{font-size:12px}
}
@media print{
 body,article,header,footer{background:white;color:black;padding:0}
 header small,header p{color:black}nav,details,.legend,.bars,.jump{display:none}
 section[hidden]{display:block!important}section+section{break-before:page}
 article{break-inside:avoid;padding:8px 12px;margin:8px 0}
 td,th{padding:5px;font-size:13px}
}
</style>
</head>
<body>
<header>
<small>FREEBSD · AMD64 · QEMU TCG</small>
<h1>SMBXFS · BUILD32 et BUILD33</h1>
<p>Débits et durée d’un cycle complet sur un partage Samba en mémoire</p>
</header>
<nav id="filters" aria-label="Choix des mesures">
<label>FreeBSD<select id="os"><option>15.2</option><option>14.5</option></select></label>
<label>Dialecte SMB<select id="dialect"><option value="2.1">2.1 signé</option><option value="3.1.1">3.1.1 chiffré</option></select></label>
<label>Opération<select id="op"><option value="write_fsync">Écriture + fsync</option>
<option value="read">Lecture</option></select></label>
</nav>
<noscript><style>nav{display:none}</style><p>Toutes les mesures figurent ci-dessous.</p></noscript>
<aside>Les mesures de débit excluent l’ouverture et la fermeture du fichier.
Le cycle complet de 64 Kio inclut ces opérations, de la création à la suppression du fichier.</aside>
<main id="panels" aria-live="polite">
"""

TAIL = """
</main>
<footer>
<h2>Comment lire les résultats</h2>
<p>Dans la campagne principale, les deux configurations sont exécutées successivement sur un hôte partagé.
Une seule paire de VM client et serveur est active à la fois.
Chaque client alterne les deux versions du module dans la même VM.
Les débits sont les médianes de trois passages par BUILD, en millions d’octets par seconde.
La série par taille commence par un échauffement de 64 Kio exclu des résultats.
Les tailles de fichiers sont binaires, avec 1 Mio = 1 048 576 octets.</p>
<p>L’écart compare les médianes avant arrondi, rapportées au BUILD32.
Le vert indique un meilleur débit ou une durée plus courte. Les compteurs sont présentés séparément.
Les barres ont une échelle commune à chaque tableau.
Les trois mesures de chaque série permettent d’en apprécier la dispersion.</p>
<p>Les mesures proviennent de clients virtuels amd64 sous QEMU TCG.
La charge de l’hôte et l’émulation influencent notamment les petits transferts.
Ces résultats ne permettent pas de prédire le débit d’un serveur physique.</p>
</footer>
<script>
function draw() {
    const ids = ['os', 'dialect', 'op'];
    const choice = ids.map(id => document.getElementById(id).value).join('-');
    for (const panel of document.querySelectorAll('main section')) {
        panel.hidden = panel.id !== choice;
    }
}
for (const select of document.querySelectorAll('select')) {
    select.addEventListener('change', draw);
}
draw();
</script>
</body>
</html>
"""


def fmt(x):
    return f"{x:.2f}".replace(".", ",")


# Keep the direction of the displayed percentage. Invert only the
# color classification for time, where smaller values are preferable.
def delta(a, b, latency=False):
    change = 100 * (b / a - 1)
    sign = -change if latency else change
    style = "flat" if abs(sign) < 0.05 else ("gain" if sign > 0 else "loss")
    value = (
        "0,0"
        if style == "flat"
        else f"{change:+.1f}".replace(".", ",").replace("-", "−")
    )
    return f'<td class="{style}">{value} %</td>'


def measurement(row):
    """Use raw measurements for all arithmetic, including percentage changes."""
    pair = []
    for w in (32, 33):
        samples = [int(row[f"BUILD{w}_run{i}_us"]) for i in (1, 2, 3)]
        if min(samples) <= 0 or median(samples) != int(row[f"BUILD{w}_us"]):
            raise ValueError(f"Bad time series for BUILD{w}")
        if row["test"] == "cycle":
            pair.append([us / int(row["iterations"]) / 1000 for us in samples])
        else:
            amount = int(row["bytes_per_file"]) * int(row["processes"])
            pair.append([amount / us for us in samples])
    return pair


# Expand a row into two ordered sample series. These are elapsed-time
# derivatives in the displayed unit, not the raw microseconds in CSV.
def details(rows, unit):
    output = [
        f"<details><summary>Trois passages par BUILD en {unit}</summary>",
        "<table><thead><tr><th>Cas</th><th>BUILD</th><th>1</th><th>2</th><th>3</th>",
        "</tr></thead><tbody>",
    ]
    for label, pair in rows:
        for index, values in enumerate(pair):
            cells = "".join(f"<td>{fmt(x)}</td>" for x in values)
            output.append(
                f'<tr><th scope="row">{label}</th><td>{32+index}</td>{cells}</tr>'
            )
    return "".join(output) + "</tbody></table></details>"


# Each table uses a common scale for both builds, recalculated for
# the selected OS, dialect, operation and workload.
def throughput(entries, suite, op):
    size = suite == "size"
    field = "bytes_per_file" if size else "processes"
    rows = sorted(
        (r for r in entries if r["test"] == suite and r["op"] == op),
        key=lambda r: int(r[field]),
    )
    expected = [65536, 1048576, 10485760, 104857600] if size else [1, 4, 8, 16, 32]
    if [int(r[field]) for r in rows] != expected:
        raise ValueError(f"Incomplete data for {suite} {op}")

    if size:
        title = "Un fichier · Mo/s"
        header = "Taille"
        note = "Un processus, appels de 1 Mio au maximum. Lecture après fermeture et réouverture."
    else:
        title = "Débit agrégé · Mo/s"
        header = "Processus"
        note = (
            "Chaque processus transfère un fichier distinct de 1 Mio sur le même montage. "
            "Le fichier reste ouvert entre écriture et lecture."
        )
    output = [
        f"<article><h3>{title}</h3><p>{note}</p>",
        f'<table><thead><tr><th>{header}</th><th class="bars">Débit</th>',
        "<th>BUILD32</th><th>BUILD33</th><th>Écart</th></tr></thead><tbody>",
    ]
    pairs = []
    for row in rows:
        n = int(row[field])
        label = ("64 Kio" if n == 65536 else f"{n//1048576} Mio") if size else str(n)
        pairs.append((label, measurement(row)))
    scale = max(median(v) for _, pair in pairs for v in pair)
    for label, pair in pairs:
        a, b = map(median, pair)
        bars = "".join(f'<i style="width:{100*x/scale:.3f}%"></i>' for x in (a, b))
        output.append(
            f'<tr><th scope="row">{label}</th><td class="bars" aria-hidden="true">{bars}</td>'
            f"<td>{fmt(a)}</td><td>{fmt(b)}</td>{delta(a, b)}</tr>"
        )
    return "".join(output) + "</tbody></table>" + details(pairs, "Mo/s") + "</article>"


# The cycle includes both directions on one file. Reuse its timing
# on both operation views and normalize each batch before display.
def cycle(entries):
    (row,) = [r for r in entries if r["test"] == "cycle"]
    pair = measurement(row)
    a, b = map(median, pair)
    iterations = int(row["iterations"])
    return f"""<article class="cycle">
<h3>Cycle complet · 64 Kio</h3>
<p>Création, écriture, fsync, fermeture, réouverture, lecture, fermeture et suppression.
Le filtre d’opération ne modifie pas cette mesure. Une durée plus courte est préférable.</p>
<table><thead><tr><th>Durée</th><th>BUILD32</th><th>BUILD33</th><th>Écart</th></tr></thead>
<tbody><tr><th scope="row">ms / fichier</th><td>{fmt(a)}</td><td>{fmt(b)}</td>
{delta(a, b, latency=True)}</tr></tbody></table>
<p>Médiane de trois lots de {iterations} fichiers, après division du temps de chaque lot par {iterations}.</p>
{details([('64 Kio', pair)], 'ms / fichier')}
</article>"""


# A missing or header-only diagnostic is unavailable. A nonempty
# partial set would bias the displayed medians and must be rejected.
def read_optional(name, expected):
    path = ROOT / name
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if rows and len(rows) != expected:
        raise ValueError(f"Incomplete {name}")
    return rows


def activity(counters, server, version, dialect):
    """Report only counters with all three readings for both builds."""

    def subset(rows):
        return [r for r in rows if r["FreeBSD"] == version and r["SMB"] == dialect]

    def line(rows, field, label):
        values = []
        for build in ("32", "33"):
            samples = [int(r[field]) for r in rows if r["BUILD"] == build and r.get(field)]
            if len(samples) != 3:
                return ""
            values.append(median(samples))
        a, b = values
        # A counter change is diagnostic. Its sign does not imply a speedup.
        diff = f"{100*(b/a-1):+.1f} %".replace(".", ",").replace("-", "−") if a else "—"
        return f'<tr><th scope="row">{label}</th><td>{a}</td><td>{b}</td><td>{diff}</td></tr>'

    def card(title, note, body):
        if not body:
            return ""
        return (
            f'<article class="activity"><h3>{title}</h3><p>{note}</p>'
            "<table><thead><tr><th>Série</th><th>BUILD32</th><th>BUILD33</th>"
            f"<th>Écart</th></tr></thead><tbody>{body}</tbody></table></article>"
        )

    readings = subset(counters)
    fields = [
        ("wait_switches", "Commutations en attente"),
        ("io_allocs", "Allocations de transfert"),
        ("tx_busy", "Contentions en émission"),
    ]
    kernel = "".join(line(readings, key, label) for key, label in fields)
    result = card(
        "Activité du module",
        "Valeurs médianes par passage, lecture et écriture réunies, cycles compris. "
        "Les allocations comptées excluent les mbufs de la pile TCP et les allocations internes d’OpenCrypto.",
        kernel,
    )
    # These path-specific counters exist only in the newer build. Keep
    # them separate from the comparison of counters common to both.
    direct = [r for r in readings if r["BUILD"] == "33" and r.get("compounds")]
    if len(direct) == 3:

        def mid(key):
            return median(int(r[key]) for r in direct)

        inbound = (
            f"{fmt(mid('mbuf_rx_kib')/1024)} Mio reçus sur les chaînes de mbufs"
            if dialect == "2.1"
            else "réception dans le tampon de déchiffrement"
        )
        result += (
            '<article class="activity"><h3>Chemins de transfert du BUILD33</h3>'
            f'<p>{fmt(mid("mbuf_tx_kib")/1024)} Mio transmis directement depuis les mbufs, '
            f"{inbound}. Les volumes incluent l’échauffement et les cycles.</p>"
            f'<p>{mid("compounds")} trames composées envoyées par passage en médiane, '
            f'dont {mid("compound_sets")} avec SET_INFO. '
            f'Le client a utilisé des commandes séparées {mid("compound_fallbacks")} fois '
            "en médiane, faute de crédits ou de places disponibles.</p></article>"
        )
    records = subset(server)
    tests = [
        ("size", "Par taille"),
        ("parallel", "Multiprocessus"),
        ("cycle", "Cycles complets"),
    ]
    opens = "".join(
        line([r for r in records if r["test"] == key], "opens", label)
        for key, label in tests
    )
    return result + card(
        "Ouvertures de fichiers relevées par Samba",
        "Médianes par série. La série par taille inclut l’échauffement. "
        "Les nombres d’ouvertures et de fermetures correspondent pour chaque nom de fichier.",
        opens,
    )


def four_control(rows, version, op):
    """Keep the separate three-build experiment outside the main medians."""
    data = {}
    for row in rows:
        if row["FreeBSD"] != version or row["op"] != op:
            continue
        build = int(row["BUILD"].removeprefix("BUILD"))
        if (
            row["SMB"] != "2.1"
            or int(row["processes"]) != 4
            or int(row["bytes_per_file"]) != 1048576
            or int(row["n"]) != 12
            or build in data
        ):
            raise ValueError(f"Unexpected four-worker measurement for {version} {op}")
        data[build] = row
    if set(data) != {31, 32, 33}:
        raise ValueError(f"Incomplete four-worker comparison for {version} {op}")

    def metric(baseline, change):
        style = "flat" if abs(change) < 0.05 else ("gain" if change > 0 else "loss")
        value = (
            "0,0"
            if style == "flat"
            else f"{change:+.1f}".replace(".", ",").replace("-", "−")
        )
        return (
            f"<div><span>BUILD33 face au BUILD{baseline}</span>"
            f'<strong class="{style}">{value} %</strong></div>'
        )

    rates = {w: float(r["MB_s"]) for w, r in data.items()}
    # The four-worker CSV already supplies the primary comparison.
    # Use median durations for the other baseline to avoid rate rounding.
    versus32 = float(data[33]["delta_vs_32_pct"])
    versus31 = 100 * (float(data[31]["median_us"]) / float(data[33]["median_us"]) - 1)
    output = [
        f'<article class="four" id="four-{version}-{op}">',
        "<h3>Contrôle à quatre processus · SMB 2.1 signé</h3>",
        f"<p>FreeBSD {version} · {OPERATIONS[op]} · Quatre fichiers de 1 Mio chacun. "
        "Ces mesures complémentaires sont exclues des médianes de la série principale.</p>",
        '<div class="metrics">',
        metric(32, versus32),
        metric(31, versus31),
        "</div>",
        "<p>Débit agrégé en Mo/s. La référence de chaque version est le débit "
        "calculé à partir du temps médian de ses douze passages.</p>",
        "<table><thead><tr><th>Version</th><th>Débit</th><th>Min.</th>"
        "<th>Max.</th><th>Plus rapide<br>que BUILD32</th></tr></thead><tbody>",
    ]
    raw = {}
    for build in (31, 32, 33):
        row = data[build]
        times = [int(row[f"run{i}_us"]) for i in range(1, 13)]
        if min(times) <= 0 or rates[build] <= 0:
            raise ValueError(f"Invalid four-worker time in BUILD{build}")
        raw[build] = [4 * 1048576 / us for us in times]
        wins = "—" if build == 32 else f"{int(row['wins_vs_32'])} / 12"
        highlight = ' class="latest"' if build == 33 else ""
        output.append(
            f'<tr{highlight}><th scope="row">BUILD{build}</th><td>{fmt(rates[build])}</td>'
            f"<td>{fmt(min(raw[build]))}</td><td>{fmt(max(raw[build]))}</td><td>{wins}</td></tr>"
        )
    output.append(
        "</tbody></table><p>La dernière colonne compare les passages de même rang. "
        "Les extrêmes montrent la dispersion. Les trois versions ont été testées "
        "dans les six ordres possibles sur la même VM. Chaque montage a servi à deux "
        "passages successifs. Les douze mesures sont donc en partie corrélées.</p>"
        "<details><summary>Les douze passages en Mo/s</summary>"
        "<table><thead><tr><th>Passage</th><th>BUILD31</th><th>BUILD32</th>"
        "<th>BUILD33</th></tr></thead><tbody>"
    )
    for i in range(12):
        cells = "".join(f"<td>{fmt(raw[w][i])}</td>" for w in (31, 32, 33))
        output.append(f'<tr><th scope="row">{i+1}</th>{cells}</tr>')
    return "".join(output) + "</tbody></table></details></article>"


# Pre-render all eight views so printing and script-free viewing
# still expose the complete data. JavaScript selects existing sections.
def render(data):
    counters = read_optional("counters.csv", 24)
    server = read_optional("server_counts.csv", 72)
    four = read_optional("four.csv", 12)
    if len(data) != 76:
        raise ValueError("Expected 72 throughput and 4 cycle comparisons")
    chunks = [HEAD]
    for version in ("15.2", "14.5"):
        for dialect in ("3.1.1", "2.1"):
            group = [r for r in data if r["FreeBSD"] == version and r["SMB"] == dialect]
            for op, label in OPERATIONS.items():
                control = four and dialect == "2.1"
                chunks.append(
                    f'<section id="{version}-{dialect}-{op}">'
                    f"<h2>FreeBSD {version} · SMB {dialect} · {label}</h2>"
                )
                if control:
                    chunks.append(
                        f'<a class="jump" href="#four-{version}-{op}">'
                        "Voir les 12 passages à quatre processus avec les BUILD31, 32 et 33</a>"
                    )
                chunks.append(
                    '<div class="legend"><span>BUILD32</span><span>BUILD33</span></div>'
                )
                chunks.append(throughput(group, "size", op))
                chunks.append(throughput(group, "parallel", op))
                if control:
                    chunks.append(four_control(four, version, op))
                chunks.append(cycle(group))
                chunks.append(activity(counters, server, version, dialect))
                chunks.append("</section>")
    return "\n".join(chunks + [TAIL])


if __name__ == "__main__":
    with (ROOT / f"{NAME}.csv").open(encoding="utf-8", newline="") as stream:
        report = render(list(csv.DictReader(stream)))
    (ROOT / f"{NAME}.html").write_text(report, encoding="utf-8")
