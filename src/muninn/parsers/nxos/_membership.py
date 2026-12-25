"""Connected group membership tables shared by NX-OS IGMP and MLD."""

import re
from typing import NotRequired, TypedDict

from muninn.parsers.nxos._multicast import (
    aligned,
    blocks,
    insert,
    interface,
    lines,
    number,
    present,
    split_interface,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.schema import GroupAddress, InterfaceName, SourceAddress


class Membership(TypedDict):
    """Membership type, timers, and reporter for one interface."""

    type: NotRequired[str]
    uptime: NotRequired[str]
    expires: NotRequired[str]
    last_reporter: NotRequired[str]


class Group(TypedDict, total=False):
    """Group-wide and source-specific memberships."""

    interfaces: dict[InterfaceName, Membership]
    sources: dict[SourceAddress, dict[InterfaceName, Membership]]


class MembershipVrf(TypedDict):
    """Connected membership table for one VRF."""

    total_entries: NotRequired[int]
    groups: dict[GroupAddress, Group]


_COLUMNS = re.compile(
    r"Group Address\s+Type\s+Interface\s+Uptime\s+Expires\s+Last Reporter"
)
_IPV6 = r"[0-9a-fA-F]*:[0-9a-fA-F:]+"
_MLD_GROUP = re.compile(rf"\((\*|{_IPV6}),\s*({_IPV6})\)")
_MLD_TYPE = re.compile(rf"Type: (\S+), Interface: ({INTERFACE_NAME})")
_MLD_TIMERS = re.compile(
    r"Uptime/Expires: ([Nn]/[Aa]|[^/]+)/([^,]+), Last Reporter:(?: (\S+))?"
)


def _membership(kind: str, uptime: str, expires: str, reporter: str) -> Membership:
    entry: Membership = {}
    if present(kind):
        entry["type"] = kind
    if present(uptime):
        entry["uptime"] = uptime
    if present(expires):
        entry["expires"] = expires
    if present(reporter):
        entry["last_reporter"] = reporter
    return entry


def _mld_rows(rows: list[str], groups: dict[str, Group]) -> None:
    for header, body in blocks(rows, _MLD_GROUP):
        if len(body) not in (1, 2):
            raise ValueError(f"Invalid MLD membership: {header[0]} {body}")
        kind = _MLD_TYPE.fullmatch(body[0].strip())
        timers = _MLD_TIMERS.fullmatch(body[1].strip()) if len(body) == 2 else None
        if not kind or (len(body) == 2 and not timers):
            raise ValueError(f"Invalid MLD membership: {body}")
        group = groups.setdefault(header[2], {})
        entries = group.setdefault("sources", {}).setdefault(header[1], {})
        item = _membership(kind[1], *(timers.groups() if timers else ("", "", "")))
        insert(entries, interface(kind[2]), item, header[0])


_LEGEND = re.compile(
    r"Type: S - Static, D - Dynamic, L - Local, T - SSM Translated(?:, H - Host Proxy)?"
)


def _unwrapped(rows: list[str]) -> list[str]:
    # Keep an address-only group heading separate from its indented sources.
    result: list[str] = []
    for raw in rows:
        if (
            result
            and raw[0].isspace()
            and (
                (
                    re.fullmatch(_IPV6, result[-1].strip())
                    and re.match(rf"\s+\S+\s+{INTERFACE_NAME}\s", raw)
                )
                or re.fullmatch(rf"\s*\S+\s+\S+\s+{INTERFACE_NAME}", result[-1])
            )
        ):
            result[-1] += " " + raw.strip()
        else:
            result.append(raw)
    return result


def _flat_rows(rows: list[str]) -> list[tuple[str, str]]:
    result = []
    starts: tuple[int, ...] = ()
    for raw in _unwrapped(rows):
        line = raw.strip()
        if _COLUMNS.fullmatch(line):
            starts = tuple(
                line.index(x)
                for x in ("Group", "Type", "Interface", "Uptime", "Expires", "Last")
            )
            continue
        if _LEGEND.fullmatch(line) or line == "* - Cache Only":
            continue
        if starts and len(line.split()) < len(starts):
            line = aligned(split_interface(line, starts[2], starts[3]), starts)
        result.append((raw, line))
    return result


def _table(rows: list[str], groups: dict[str, Group], address: str) -> None:
    pattern = re.compile(
        rf"({address})\s+(\S+)\s+({INTERFACE_NAME})\s+(\S+)\s+(\S+)(?:\s+(\S+))?"
    )
    parent = None
    pending = False
    for raw, line in _flat_rows(rows):
        if re.fullmatch(address, line):
            if pending:
                raise ValueError(f"Missing source for {parent}")
            parent, pending = line, True
            continue
        match = pattern.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid membership: {line}")
        if parent and raw[0].isspace():
            group = groups.setdefault(parent, {})
            entries = group.setdefault("sources", {}).setdefault(match[1], {})
            pending = False
        else:
            if pending:
                raise ValueError(f"Missing source for {parent}")
            parent = None
            entries = groups.setdefault(match[1], {}).setdefault("interfaces", {})
        item = _membership(match[2], match[4], match[5], match[6])
        insert(entries, interface(match[3]), item, line)
    if pending:
        raise ValueError(f"Missing source for {parent}")


def memberships(output: str, protocol: str) -> dict[str, MembershipVrf]:
    """Read either a membership table or the multi-line MLD layout."""
    vrfs: dict[str, MembershipVrf] = {}
    heading = re.compile(
        rf'{protocol} Connected Group Membership for VRF "([^"]+)"'
        r" - (\S+) total entries"
    )
    for header, rows in blocks(lines(output), heading):
        entry: MembershipVrf = {"groups": {}}
        if present(header[2]):
            entry["total_entries"] = number(header[2], header[0])
        insert(vrfs, header[1], entry, header[0])
        if protocol == "MLD" and rows and rows[0].strip().startswith("("):
            _mld_rows(rows, entry["groups"])
        else:
            _table(rows, entry["groups"], IPV4_ADDRESS if protocol == "IGMP" else _IPV6)
        if entry.get("total_entries") and not entry["groups"]:
            raise ValueError(f"No memberships for {header[0]}")
    if not vrfs:
        raise ValueError("No membership tables")
    return vrfs
