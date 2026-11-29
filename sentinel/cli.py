import argparse
import sys

from .detector import detect_bruteforce
from .parser import parse_file
from .report import to_html, to_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description="Détection de force brute SSH")
    parser.add_argument("log", help="chemin du fichier auth.log")
    parser.add_argument("--html", action="store_true", help="rapport HTML au lieu de Markdown")
    args = parser.parse_args(argv)

    alerts = detect_bruteforce(parse_file(args.log))
    sys.stdout.write(to_html(alerts, args.log) if args.html else to_markdown(alerts, args.log))
    return 1 if any(a.compromised for a in alerts) else 0
