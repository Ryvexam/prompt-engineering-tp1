import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

LINE_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[\d+\]: (?P<message>.*)$"
)
FAILED_RE = re.compile(r"Failed password for (?P<user>\S+) from (?P<ip>[\d.]+) port \d+")
INVALID_RE = re.compile(r"Invalid user (?P<user>.*) from (?P<ip>[\d.]+) port \d+")
ACCEPTED_RE = re.compile(r"Accepted \w+ for (?P<user>\S+) from (?P<ip>[\d.]+) port \d+")

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    host: str
    kind: str
    user: str
    ip: str
    raw: str


def parse_line(line: str, year: int = 2026) -> Event | None:
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    timestamp = datetime.strptime(
        f"{year} {match['month']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
    )
    message = match["message"]
    for kind, regex in (("failed", FAILED_RE), ("accepted", ACCEPTED_RE)):
        found = regex.search(message)
        if found:
            return Event(timestamp, match["host"], kind, found["user"], found["ip"], line.strip())
    return None


def parse_file(path: Path, year: int = 2026) -> list[Event]:
    events = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            event = parse_line(line, year)
            if event:
                events.append(event)
    return events


def resolve_log(name: str) -> Path:
    return DATA_DIR / name
