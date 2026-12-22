"""Shared IOS-XR HSRP and VRRP summary tables."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.schema import AddressFamily, SchemaDoc

SessionState = Annotated[str, SchemaDoc("HSRP or VRRP state or `ALL` for all states.")]
Status = Annotated[str, SchemaDoc("Status label or `total` for all statuses.")]


class StateCounts(TypedDict):
    """Counters in a state row."""

    sessions: int
    slaves: int
    total: int


class FamilySummary(TypedDict):
    """Counters for one address family."""

    states: dict[SessionState, StateCounts]
    interfaces: NotRequired[dict[Status, int]]
    virtual_addresses: NotRequired[dict[Status, int]]
    bfd_sessions: NotRequired[dict[Status, int]]


class FhrpSummary(TypedDict):
    """Protocol summary with global tracking counters."""

    families: dict[AddressFamily, FamilySummary]
    tracked_objects: NotRequired[dict[Status, int]]
    bfd_sessions: NotRequired[dict[Status, int]]


_FOOTER = re.compile(
    r"(\d+)\s+(Tracked Objects|(?:IPv[46] )?BFD sessions"
    r"|Virtual IPv[46] addresses|(?:HSRP|VRRP) IPv[46] interfaces)\s+\(([^)]+)\)"
)


def _footer(match: re.Match[str], result: FhrpSummary) -> None:
    total, label, detail = match.groups()
    counts = {"total": int(total)}
    for item in detail.split(","):
        value, state = item.split()
        if state in counts:
            raise ValueError(f"Duplicate counter: {match[0]}")
        counts[state] = int(value)
    if label == "Tracked Objects":
        result["tracked_objects"] = counts
    elif label == "BFD sessions":
        result["bfd_sessions"] = counts
    elif label.startswith("Virtual "):
        result["families"][label.split()[1]]["virtual_addresses"] = counts
    elif label.endswith(" interfaces"):
        result["families"][label.split()[1]]["interfaces"] = counts
    else:
        result["families"][label.split()[0]]["bfd_sessions"] = counts


def parse_summary(output: str) -> FhrpSummary:
    """Read parallel IPv4 and IPv6 columns and the totals below them."""
    result = FhrpSummary(families={"IPv4": {"states": {}}, "IPv6": {"states": {}}})
    labels: set[str] = set()
    for line in map(str.strip, output.splitlines()):
        if footer := _FOOTER.fullmatch(line):
            if footer[2] in labels:
                raise ValueError(f"Duplicate summary counters: {line}")
            labels.add(footer[2])
            _footer(footer, result)
            continue
        if not (
            row_match := re.fullmatch(
                r"(ALL|ACTIVE|STANDBY|SPEAK|LISTEN|LEARN|INIT"
                r"|MASTER \(owner\)|MASTER|BACKUP)"
                r"\s+(\d.*)",
                line,
            )
        ):
            continue
        state = row_match[1]
        values = row_match[2].split()
        if len(values) != 6 or state in result["families"]["IPv4"]["states"]:
            raise ValueError(f"Invalid summary row: {line}")
        for family, row in zip(
            result["families"].values(), (values[:3], values[3:]), strict=True
        ):
            sessions, slaves, total = map(int, row)
            family["states"][state] = StateCounts(
                sessions=sessions, slaves=slaves, total=total
            )
    if "ALL" not in result["families"]["IPv4"]["states"]:
        raise ValueError("Missing summary totals")
    return result
