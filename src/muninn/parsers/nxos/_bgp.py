"""Shared NX-OS BGP command arguments and routing table headings."""

import re
from collections.abc import Iterator

from muninn.parsers.nxos._cli import counts, placeholder

# Limit command matching to address families so a route table does not
# shadow other commands with the same VRF prefix.
FAMILY = (
    r"(?P<address_family>all|link-state|ipv[46] "
    r"(?:unicast|multicast|label unicast|mvpn)|ipv4 mdt"
    r"|vpnv[46] unicast|l2vpn (?:evpn|vpls))"
)
VRF_FAMILY = rf"show bgp vrf (?P<vrf>[^\s|]+) {FAMILY}"
NEIGHBOR = rf"{VRF_FAMILY} neighbors (?P<neighbor>[\da-fA-F:.]+)"

VRF_HEADER = re.compile(
    r"BGP routing table information for VRF (\S+),\s*address family (.+?)\s*"
)
TABLE_VERSION = re.compile(
    r"BGP table version is (\S+),\s*[Ll]ocal\s+[Rr]outer\s+ID\s+is\s+(\S+)\s*"
)


def _preamble(line: str) -> bool:
    """Recognize command echoes, timestamps, and prompts before the first table."""
    return (
        re.match(r"(?:\S*#\s*)?show (?:ip )?bgp\b", line, re.I) is not None
        or "%UNICON-20-INFO: +++ execute" in line
        or line.startswith(("Load for ", "Time source "))
        or line.endswith("#")
    )


def vrf_sections(output: str) -> Iterator[tuple[str, str, list[str]]]:
    """Split routing or label tables without disturbing flag positions."""
    lines = output.expandtabs().strip().splitlines()
    if lines and re.fullmatch(r"\S+#", lines[-1]):
        lines.pop()
    heading = None
    rows: list[str] = []
    for line in lines:
        if match := VRF_HEADER.fullmatch(line):
            if heading:
                yield heading[1], heading[2], rows
            heading, rows = match, []
        elif heading:
            if line.strip():
                rows.append(line.rstrip())
        elif line.strip() and not _preamble(line.strip()):
            raise ValueError(f"BGP route before VRF heading: {line}")
    if heading:
        yield heading[1], heading[2], rows


def table_header(
    lines: list[str], columns: re.Pattern[str]
) -> tuple[int | None, str | None, int]:
    """Return table version, router ID, and the column heading index."""
    if not lines or not (version := TABLE_VERSION.fullmatch(lines[0])):
        raise ValueError(f"Missing BGP table version: {lines[:1]}")
    for index, line in enumerate(lines[1:], 1):
        if columns.fullmatch(line):
            counters = counts(("table_version",), [version[1]], lines[0])
            router = None if placeholder(version[2]) else version[2]
            return counters.get("table_version"), router, index
        if not line.startswith(("Status:", "Path type:", "Origin codes:")):
            raise ValueError(f"Unexpected BGP table line: {line}")
    raise ValueError(f"Missing column heading after {lines[0]}")
