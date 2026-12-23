"""Validate and review offline access-control event records."""

from collections import Counter, defaultdict
from collections.abc import Collection, Sequence

Log = tuple[int, str, str, str]
DEFAULT_EVENTS = ("ACCESS_GRANTED", "ACCESS_DENIED", "DOOR_OPEN", "DOOR_CLOSED")
ACCESS_EVENTS = ("ACCESS_GRANTED", "ACCESS_DENIED")
DOOR_EVENTS = ("DOOR_OPEN", "DOOR_CLOSED")


def _invalid_reason(log: object, valid_events: Collection[str]) -> str | None:
    if not isinstance(log, (tuple, list)) or len(log) != 4:
        return "record must contain time, location, event and credential identifier"
    time, location, event, credential = log
    if type(time) is not int or time <= 0:
        return "time must be a positive integer number of minutes"
    if type(location) is not str or not location:
        return "location must be a non-empty string"
    if type(event) is not str or event not in valid_events:
        return "event must be in the selected event set"
    if type(credential) is not str:
        return "credential identifier must be a string"
    if event in ACCESS_EVENTS and len(credential) < 4:
        return "access events require a credential identifier of at least four characters"
    return None


def get_invalid_logs(
    logs: Sequence[object], valid_events: Collection[str] = DEFAULT_EVENTS
) -> list[object]:
    """Return invalid records in input order, retaining duplicate records."""
    return [log for log in logs if _invalid_reason(log, valid_events) is not None]


def first_successful_time(
    logs: Sequence[Log], valid_events: Collection[str] = DEFAULT_EVENTS
) -> dict[str, tuple[int, str]]:
    """Find each location's earliest allowed grant; keep the first input on ties.

    As with the other analysis functions, records should be validated first.
    """
    first_successful: dict[str, tuple[int, str]] = {}
    for time, location, event, credential in logs:
        if event == "ACCESS_GRANTED" and event in valid_events:
            if location not in first_successful or time < first_successful[location][0]:
                first_successful[location] = (time, credential)
    return first_successful


def location_timeline(
    logs: Sequence[Log], valid_events: Collection[str], location: str
) -> list[str]:
    """Format one location's events chronologically, preserving input order on ties."""
    selected = sorted(
        (log for log in logs if log[1] == location and log[2] in valid_events),
        key=lambda log: log[0],
    )
    return [
        f"{time}: {event}" if event in DOOR_EVENTS else f"{time}: {event} {credential}"
        for time, _, event, credential in selected
    ]


def brute_force_locations(
    logs: Sequence[Log], valid_events: Collection[str], window: int
) -> list[str]:
    """Flag locations with three distinct denied identifiers in an inclusive window.

    This is an offline review rule. It does not attempt credential guessing.
    Repeated events for one identifier do not increase the distinct count.
    """
    if type(window) is not int or window <= 0:
        raise ValueError("window must be a positive integer number of minutes")
    if "ACCESS_DENIED" not in valid_events:
        return []

    locations: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for time, location, event, credential in logs:
        if event == "ACCESS_DENIED":
            locations[location].append((time, credential))

    flagged = []
    for location, attempts in locations.items():
        attempts.sort(key=lambda attempt: attempt[0])
        counts: Counter[str] = Counter()
        left = 0
        for time, credential in attempts:
            counts[credential] += 1
            while time - attempts[left][0] > window:
                old_credential = attempts[left][1]
                counts[old_credential] -= 1
                if counts[old_credential] == 0:
                    del counts[old_credential]
                left += 1
            if len(counts) >= 3:
                flagged.append(location)
                break
    return sorted(flagged)


def analyse_logs(
    logs: Sequence[object],
    window: int = 5,
    valid_events: Collection[str] = DEFAULT_EVENTS,
    location: str | None = None,
) -> dict:
    """Validate once, then build a JSON-compatible report from accepted records."""
    accepted: list[Log] = []
    rejected = []
    for index, log in enumerate(logs):
        reason = _invalid_reason(log, valid_events)
        if reason is not None:
            rejected.append({"index": index, "record": log, "reason": reason})
        else:
            accepted.append(tuple(log))

    locations = sorted({log[1] for log in accepted})
    if location is not None:
        locations = [location]
    first_access = first_successful_time(accepted, valid_events)
    return {
        "summary": {
            "records": len(logs),
            "accepted": len(accepted),
            "rejected": len(rejected),
        },
        "window_minutes": window,
        "invalid_records": rejected,
        "first_successful_access": {
            loc: {"time": time, "credential_identifier": credential}
            for loc, (time, credential) in sorted(first_access.items())
        },
        "timelines": {
            loc: location_timeline(accepted, valid_events, loc) for loc in locations
        },
        "flagged_locations": brute_force_locations(accepted, valid_events, window),
    }
