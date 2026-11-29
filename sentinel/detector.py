from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from .parser import Event

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW = timedelta(minutes=10)


@dataclass
class Alert:
    ip: str
    attempts: int
    users: list[str]
    first_seen: str
    last_seen: str
    compromised: bool


def detect_bruteforce(events: list[Event], threshold: int = DEFAULT_THRESHOLD,
                      window: timedelta = DEFAULT_WINDOW) -> list[Alert]:
    failures = defaultdict(list)
    successes = defaultdict(list)
    for event in events:
        if event.kind in ("failed", "invalid_user"):
            failures[event.ip].append(event)
        elif event.kind == "accepted":
            successes[event.ip].append(event)

    alerts = []
    for ip, attempts in failures.items():
        attempts.sort(key=lambda e: e.timestamp)
        start = 0
        burst = []
        for end, event in enumerate(attempts):
            while event.timestamp - attempts[start].timestamp > window:
                start += 1
            if end - start + 1 > len(burst):
                burst = attempts[start:end + 1]
        if len(burst) > threshold:
            last = burst[-1].timestamp
            compromised = any(s.timestamp >= last for s in successes[ip])
            alerts.append(Alert(
                ip=ip,
                attempts=len(burst),
                users=sorted({e.user for e in burst}),
                first_seen=burst[0].timestamp.isoformat(),
                last_seen=last.isoformat(),
                compromised=compromised,
            ))
    return sorted(alerts, key=lambda a: a.attempts, reverse=True)


def detect_all(events: list[Event]) -> list[dict]:
    return [alert.__dict__ for alert in detect_bruteforce(events)]
