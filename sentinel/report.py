from .detector import Alert


def to_markdown(alerts: list[Alert], source: str) -> str:
    lines = [f"# Rapport sentinel-lite — {source}", ""]
    if not alerts:
        lines.append("Aucune attaque détectée.")
        return "\n".join(lines) + "\n"
    lines += ["| IP | Tentatives | Comptes visés | Début | Fin | Compromis |",
              "|---|---|---|---|---|---|"]
    for a in alerts:
        lines.append(f"| {a.ip} | {a.attempts} | {', '.join(a.users)} | {a.first_seen} | "
                     f"{a.last_seen} | {'OUI' if a.compromised else 'non'} |")
    return "\n".join(lines) + "\n"


def to_html(alerts: list[Alert], source: str) -> str:
    rows = "".join(
        f"<tr><td>{a.ip}</td><td>{a.attempts}</td><td>{', '.join(a.users)}</td></tr>"
        for a in alerts
    )
    return (f"<html><body><h1>Rapport {source}</h1><table>"
            f"<tr><th>IP</th><th>Tentatives</th><th>Comptes</th></tr>{rows}</table></body></html>")
