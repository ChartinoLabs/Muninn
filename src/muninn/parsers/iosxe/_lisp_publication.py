"""Locator tables shared by IOS-XE LISP publication and publisher reports."""

from typing import NotRequired, TypedDict, cast

from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    PREFERENCE,
    LocatorAddress,
    match_row,
    values,
)


class Locator(TypedDict):
    """RLOC preference, reachability, and optional remote domain path."""

    priority: NotRequired[int]
    weight: NotRequired[int]
    state: NotRequired[str]
    encap_iid: NotRequired[str]
    rdp: NotRequired[str]


LOCATION = rf"{PREFERENCE} (?P<state>\S+) (?P<encap_iid>\S+)"
HEADING = "Locator Pri/Wgt State Encap-IID"


def locators(rows: list[str]) -> dict[LocatorAddress, Locator]:
    """Use the column heading to determine whether a path is present."""
    if rows[0] not in (HEADING, HEADING + " RDP") or len(rows) < 2:
        raise ValueError(f"Invalid locator table: {rows[0]}")
    pattern = rf"({ADDRESS}) {LOCATION}"
    if rows[0].endswith(" RDP"):
        pattern += r" (?:\[(?P<rdp>[^\]]+)\]|-)"
    result: dict[str, Locator] = {}
    for row in rows[1:]:
        match = match_row(pattern, row)
        data = values(match, numbers=("priority", "weight"))
        add(result, match[1], cast(Locator, data), row)
    return result
