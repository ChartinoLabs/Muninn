"""NX-OS multicast interface status, membership parameters, and counters."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.parsers.nxos._multicast import (
    COUNT,
    blocks,
    fields,
    insert,
    interface,
    lines,
    number,
    present,
)
from muninn.patterns import INTERFACE_NAME
from muninn.schema import Prefix, SchemaDoc

Message = Annotated[
    str, SchemaDoc("Message type as printed in the statistics section.")
]
Counter = Annotated[str, SchemaDoc("Error or vPC counter name.")]


class Traffic(TypedDict, total=False):
    """Message counts in CLI order."""

    sent: int
    received: int
    early: int


class InterfaceStatus(TypedDict, total=False):
    """Protocol, link, and administrative status."""

    protocol_status: str
    link_status: str
    admin_status: str


ErrorKind = Annotated[str, SchemaDoc("Protocol version or paired error category.")]
ErrorCount = int | dict[ErrorKind, int]


class Statistics(TypedDict, total=False):
    """Message counts and errors, including counts by version or category."""

    general: dict[Message, Traffic]
    errors: dict[Counter, ErrorCount]


class MembershipInterface(InterfaceStatus, total=False):
    """Parameters shared by IGMP and MLD."""

    active_querier: str
    querier_version: int
    next_query_sent_in: str
    membership_count: int
    old_membership_count: int
    version: int
    host_version: int
    query_interval_seconds: int
    configured_query_interval_seconds: int
    max_response_time_seconds: int
    configured_max_response_time_seconds: int
    startup_query_interval_seconds: int
    configured_startup_query_interval_seconds: int
    startup_query_count: int
    last_member_mrt_seconds: int
    last_member_query_count: int
    group_timeout_seconds: int
    configured_group_timeout_seconds: int
    querier_timeout_seconds: int
    configured_querier_timeout_seconds: int
    unsolicited_report_interval_seconds: int
    robustness_variable: int
    configured_robustness_variable: int
    reporting_for_link_local_groups: str
    enable_refcount: int
    immediate_leave: str
    vrf_name: str
    vrf_id: int
    report_policy: str
    state_limit: int
    available_states: int
    statistics: Statistics
    pim_dr: str
    vpc_svi: str
    vpc_cfs_statistics: dict[Counter, int]


class Ipv6Addresses(TypedDict, total=False):
    """IPv6 prefixes and their status."""

    ipv6_addresses: dict[Prefix, str]


_STATUS = re.compile(
    rf"({INTERFACE_NAME}), Interface status: protocol-([^/]+)/link-([^/]+)/admin-(.+)"
)
_ADDRESS = re.compile(r"([a-fA-F0-9:]+/\d+)\s+\[(.+)\]")
_GENERAL = re.compile(rf"([^:,]+?)\s*:\s*({COUNT})/({COUNT})(?: \(early: ({COUNT})\))?")
_ERROR = re.compile(rf"([^:]+):\s*({COUNT})")
_PAIRED_ERROR = re.compile(rf"([^:]+): ({COUNT})/({COUNT})")
_ERROR_KINDS = {
    "Invalid packet types/DF subtypes": ("Invalid packet types", "DF subtypes"),
    "(*,G) Joins received with no/wrong RP": ("no", "wrong"),
    "(*,G)/(S,G) JPs received for SSM/Bidir groups": ("(*,G)", "(S,G)"),
}


def interfaces(rows: list[str]) -> Iterator[tuple[str, dict[str, object], list[str]]]:
    """Split an interface table without losing the status on its heading."""
    for heading, body in blocks(rows, _STATUS):
        entry: dict[str, object] = {
            key: value
            for key, value in zip(
                ("protocol_status", "link_status", "admin_status"),
                heading.groups()[1:],
                strict=True,
            )
            if present(value)
        }
        yield interface(heading[1]), entry, [row.strip() for row in body]


def ipv6_address(entry: dict[str, object], line: str) -> bool:
    """Collect every IPv6 address printed under an interface."""
    if line == "IPv6 address:":
        insert(entry, "ipv6_addresses", {}, line)
        return True
    addresses = entry.get("ipv6_addresses")
    if isinstance(addresses, dict) and (match := _ADDRESS.fullmatch(line)):
        insert(addresses, match[1], match[2], line)
        return True
    return False


def _pair(pair: re.Match[str], line: str) -> dict[str, int]:
    kinds = _ERROR_KINDS.get(pair[1])
    if not kinds:
        raise ValueError(f"Invalid error pair: {line}")
    return {kind: int(pair[i]) for i, kind in enumerate(kinds, 2) if present(pair[i])}


def _errors(counters: dict[str, ErrorCount], line: str) -> None:
    prefix, sep, rest = line.partition("; ")
    if sep:
        versions: dict[str, int] = {}
        for item in rest.split(", "):
            if not (m := _ERROR.fullmatch(item)):
                raise ValueError(f"Invalid version counter: {line}")
            if present(m[2]):
                insert(versions, m[1], number(m[2], line), line)
        insert(counters, prefix, versions, line)
        return
    for item in line.split(", "):
        if match := _ERROR.fullmatch(item):
            if present(match[2]):
                insert(counters, match[1], number(match[2], line), line)
        elif pair := _PAIRED_ERROR.fullmatch(item):
            insert(counters, pair[1], _pair(pair, line), line)
        else:
            raise ValueError(f"Invalid error counter: {line}")


def _traffic(pair: str, line: str) -> tuple[str, Traffic]:
    if not (m := _GENERAL.fullmatch(pair)):
        raise ValueError(f"Invalid message counters: {line}")
    traffic: Traffic = {}
    if present(m[2]):
        traffic["sent"] = number(m[2], line)
    if present(m[3]):
        traffic["received"] = number(m[3], line)
    if present(m[4]):
        traffic["early"] = number(m[4], line)
    return m[1], traffic


def statistics(stats: Statistics, line: str) -> bool:
    """Read general sent/received pairs and the following errors section."""
    if line in ("General (sent/received):", "ICMPv6 MLD Statistics (sent/received):"):
        if "general" in stats:
            raise ValueError(f"Duplicate statistics heading: {line}")
        stats["general"] = {}
    elif line == "Errors:":
        if "errors" in stats:
            raise ValueError(f"Duplicate statistics heading: {line}")
        stats["errors"] = {}
    elif "errors" in stats:
        _errors(stats["errors"], line)
    elif "general" in stats:
        for pair in line.split(", "):
            key, traffic = _traffic(pair, line)
            insert(stats["general"], key, traffic, line)
    else:
        return False
    return True


_PARAMETERS = (
    re.compile(
        r"Active querier: (?P<active_querier>[^,]+)"
        r"(?:, version: (?P<querier_version>\S+)"
        r", next query sent in: (?P<next_query_sent_in>\S+))?",
        re.I,
    ),
    re.compile(
        r"Querier version: (?P<querier_version>\S+)"
        r", next query sent in: (?P<next_query_sent_in>\S+)"
    ),
    re.compile(r"Membership count: (?P<membership_count>\S+)"),
    re.compile(r"Old Membership count (?P<old_membership_count>\S+)"),
    re.compile(r"version: (?P<version>\S+), host version: (?P<host_version>\S+)"),
    *(
        re.compile(
            rf"{name.replace('_', ' ')}: (?P<{name}_seconds>\S+) secs, "
            rf"configured value: (?P<configured_{name}_seconds>\S+) secs"
        )
        for name in (
            "query_interval",
            "max_response_time",
            "startup_query_interval",
            "group_timeout",
            "querier_timeout",
        )
    ),
    re.compile(r"startup query count: (?P<startup_query_count>\S+)"),
    re.compile(r"last member mrt: (?P<last_member_mrt_seconds>\S+) secs"),
    re.compile(r"last member query count: (?P<last_member_query_count>\S+)"),
    re.compile(
        r"unsolicited report interval: "
        r"(?P<unsolicited_report_interval_seconds>\S+) secs"
    ),
    re.compile(
        r"robustness variable: (?P<robustness_variable>\S+), "
        r"configured value: (?P<configured_robustness_variable>\S+)"
    ),
    re.compile(
        r"reporting for link-local groups: (?P<reporting_for_link_local_groups>\S+)"
    ),
    re.compile(r"interface enable refcount: (?P<enable_refcount>\S+)"),
    re.compile(r"(?:interface )?immediate leave: (?P<immediate_leave>\S+)"),
    re.compile(r"VRF name (?P<vrf_name>\S+) \(id (?P<vrf_id>\S+)\)"),
    re.compile(r"Report Policy: (?P<report_policy>.+)"),
    re.compile(
        r"State Limit: (?P<state_limit>\S+?)"
        r"(?:,\s+Available States: (?P<available_states>\S+))?"
    ),
    re.compile(r"Interface PIM DR: (?P<pim_dr>\S+)"),
    re.compile(r"Interface vPC SVI: (?P<vpc_svi>\S+)"),
)

_NUMBERS = {
    name for name, hint in MembershipInterface.__annotations__.items() if hint is int
}


def _parameter(entry: dict[str, object], line: str, protocol: str) -> bool:
    if protocol == "MLD" and ipv6_address(entry, line):
        return True
    if line in (
        "ICMPv6 MLD parameters:",
        f"{protocol} interface statistics: (only non-zero values displayed)",
    ):
        return True
    return fields(entry, line.removeprefix(protocol + " "), _PARAMETERS, _NUMBERS)


def parameters(
    entry: dict[str, object],
    rows: list[str],
    protocol: str,
    extra: tuple[re.Pattern[str], ...],
) -> None:
    """Populate interface details, including optional statistics sections."""
    stats: Statistics = {}
    cfs: dict[str, int] = {}
    for line in rows:
        if _parameter(entry, line, protocol) or fields(entry, line, extra):
            continue
        if line == "Interface vPC CFS statistics:":
            insert(entry, "vpc_cfs_statistics", cfs, line)
        elif "vpc_cfs_statistics" in entry:
            if not (match := _ERROR.fullmatch(line)):
                raise ValueError(f"Invalid vPC counter: {line}")
            if present(match[2]):
                insert(cfs, match[1], number(match[2], line), line)
        elif not statistics(stats, line):
            raise ValueError(f"Invalid {protocol} detail: {line}")
    if stats:
        entry["statistics"] = stats


def membership_blocks(
    output: str, protocol: str
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Read VRF sections with or without printed interface counts."""
    title = "IGMP" if protocol == "IGMP" else "(?:ICMPv6 )?MLD"
    heading = re.compile(rf'{title} Interfaces for VRF "([^"]+)"(?:, count: (\S+))?')
    yield from blocks(lines(output), heading)
