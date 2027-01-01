"""Parser for 'show ipv6 bgp summary' command on Arista EOS.

Arista EOS ``show ipv6 bgp summary`` displays the BGP router identifier,
local AS number, and a neighbor table with per-peer statistics including
remote AS, message counters, uptime, and either a prefix count (when the
peer is Established) or a session state string.

The output appears in three observed forms:

* a flat form with no VRF banner and a combined ``State/PfxRcd`` column;
* a single-VRF form with a ``BGP summary information for VRF <name>``
  banner and split ``State`` / ``PfxRcd`` / ``PfxAcc`` columns;
* a multi-VRF form repeating the VRF banner and table per VRF.

The parsed result is keyed by VRF name so the schema covers all forms.
"""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfNameOrDefault
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_ipv6_bgp_summary import (
        ShowIpv6BgpSummaryResultWithNulls,
    )


class NeighborEntry(TypedDict):
    """Schema for a single BGP neighbor in the summary table."""

    description: NotRequired[str]
    version: int
    remote_as: str
    msg_rcvd: int
    msg_sent: int
    in_queue: int
    out_queue: int
    up_down: str
    state: NotRequired[str]
    prefix_received: NotRequired[int]
    prefix_accepted: NotRequired[int]


class VrfEntry(TypedDict):
    """Schema for a single VRF section in the BGP summary."""

    router_id: str
    local_as: str
    neighbors: NotRequired[dict[NeighborAddress, NeighborEntry]]


class ShowIpv6BgpSummaryResult(TypedDict):
    """Schema for 'show ipv6 bgp summary' parsed output on Arista EOS."""

    vrfs: dict[VrfNameOrDefault, VrfEntry]


_VRF_BANNER_RE = re.compile(r"^BGP summary information for VRF\s+(?P<vrf>\S+)", re.I)

# Matches both "BGP router identifier ..." and "Router identifier ..." forms.
_ROUTER_ID_RE = re.compile(
    r"^(?:BGP\s+)?Router identifier\s+(?P<router_id>\S+),\s*"
    r"local AS number\s+(?P<local_as>\S+)",
    re.IGNORECASE,
)

# EVPN uses the split columns without a description.
_NEIGHBOR_HEADER_SPLIT_RE = re.compile(
    r"^Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent\s+InQ\s+OutQ\s+Up/Down"
    r"\s+State\s+PfxRcd\s+PfxAcc\s*$"
)

_HEADER_RE = re.compile(
    r"(?P<description>Description\s+)?Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent"
    r"\s+InQ\s+OutQ\s+Up/Down\s+State(?P<columns>/PfxRcd|\s+PfxRcd(?:\s+PfxAcc)?)"
)

# Match the address and fixed counters together. A description may contain
# spaces, numbers, or nothing at all. Keep the printed address text.
_ADDRESS = (
    rf"(?:{IPV4_ADDRESS}|(?=[\da-fA-F:]*::|(?:[\da-fA-F]+:){{3}})"
    r"[\da-fA-F:.]+(?:%\S+)?)"
)
_NEIGHBOR_RE = re.compile(
    r"(?:(?P<description>.+?)\s+)?"
    rf"(?P<address>{_ADDRESS})\s+"
    r"(?P<version>\d+)\s+(?P<remote_as>\d+(?:\.\d+)?)\s+"
    r"(?P<recv>\d+)\s+(?P<sent>\d+)\s+(?P<inq>\d+)\s+(?P<outq>\d+)\s+"
    r"(?P<uptime>\S+)\s+(?P<trailing>.+)"
)
_PEER_RE = re.compile(rf"{_ADDRESS}(?=\s|$)")
_DESCRIBED_PEER_RE = re.compile(rf"\s{_ADDRESS}\s+\d+\s+\d+(?:\.\d+)?\s")
_COUNTERS_RE = re.compile(r"\s+\d+\s+\d+(?:\.\d+)?(?:\s+\d+){4}\s+\S+\s+\S+")


def _neighbor_line(raw: str, column: int, name: str) -> str | None:
    """Identify peers by address or by the version, AS, and message columns."""
    if column and _PEER_RE.match(raw, column):
        # A full description can touch the first digit of the address.
        return f"{raw[:column].strip() or name} {raw[column:]}".strip()
    line = raw.strip()
    if _PEER_RE.match(line) or (column and _DESCRIBED_PEER_RE.search(line)):
        return line
    return line if _COUNTERS_RE.search(raw) else None


def _wrapped_fields(raw: str, col: int, candidate: str, name: str) -> tuple[str, str]:
    line = raw.strip()
    if _PEER_RE.fullmatch(line.split()[-1]):
        return line, name
    if len(raw) >= col - 1 and re.fullmatch(r"\w[^\s:]+", line):
        return candidate, line
    return candidate, name


def _table_lines(lines: list[str]) -> Iterator[str]:
    """Keep wrapped descriptions and peers pending across unrelated lines."""
    column = None
    name = peer = candidate = ""
    for raw in lines:
        line = raw.strip()
        if match := _HEADER_RE.fullmatch(line):
            column = raw.index("Neighbor") if match["description"] else 0
            name = candidate = ""
            yield line
        elif column is None or _ROUTER_ID_RE.match(line):
            yield line
        elif (peer or candidate) and _COUNTERS_RE.match(raw):
            yield (peer or candidate) + " " + line
            peer = candidate = name = ""
        elif row := _neighbor_line(raw, column, name):
            if peer:
                raise ValueError(f"Invalid BGP neighbor: {peer}")
            name = candidate = ""
            if _PEER_RE.fullmatch(row.split()[-1]):
                peer = row
                continue
            yield row
        elif column:
            # An unaligned address at the end of prose needs confirming counters.
            candidate, name = _wrapped_fields(raw, column, candidate, name)
    if peer:
        raise ValueError(f"Invalid BGP neighbor: {peer}")


def _valid_address(address: str) -> bool:
    try:
        ip_address(address)
    except ValueError:
        # Preserve shortened groups in sanitized IPv6 summaries.
        return bool(re.fullmatch(r"[\da-fA-F]{1,4}(?::[\da-fA-F]{1,4}){3,6}", address))
    return True


def _parse_neighbor_row(line: str, header: re.Match[str]) -> tuple[str, NeighborEntry]:
    """Read both address families and both state column layouts."""
    m = _NEIGHBOR_RE.fullmatch(line)
    if (
        not m
        or (m["description"] and not header["description"])
        or not _valid_address(m["address"])
    ):
        raise ValueError(f"Invalid BGP neighbor: {line}")
    entry = NeighborEntry(
        version=int(m["version"]),
        remote_as=m["remote_as"],
        msg_rcvd=int(m["recv"]),
        msg_sent=int(m["sent"]),
        in_queue=int(m["inq"]),
        out_queue=int(m["outq"]),
        up_down=m["uptime"],
    )
    if populated(description := m["description"]):
        entry["description"] = description
    if header["columns"] == "/PfxRcd":
        last = " ".join(m["trailing"].split())
        if last.isdecimal():
            entry["prefix_received"] = int(last)
        elif last.split()[0].isdecimal():
            raise ValueError(f"Invalid BGP neighbor: {line}")
        else:
            entry["state"] = last
    else:
        _split_state(entry, m, header)
    return m["address"], entry


def _split_state(
    entry: NeighborEntry, row: re.Match[str], header: re.Match[str]
) -> None:
    """Read the state followed by up to two optional prefix counts."""
    state, *counts = re.findall(r"\(not set\)|not set|\S+", row["trailing"], re.I)
    if counts and re.fullmatch(r"\(.+\)", counts[0]) and populated(counts[0]):
        state += " " + counts.pop(0)
    columns = header["columns"]
    if (
        state.isdecimal()
        or len(counts) > len(columns.split())
        or any(populated(value) and not value.isdecimal() for value in counts)
    ):
        raise ValueError(f"Invalid BGP neighbor: {row.string}")
    entry["state"] = state
    # Long addresses can shift the entire row. Locate a lone PfxAcc value
    # relative to State so a blank PfxRcd does not move it left.
    if len(counts) == 1 and "PfxAcc" in columns:
        accepted = max(len("State") + columns.index("PfxAcc"), len(state) + 2)
        if row["trailing"].rfind(counts[0]) >= accepted:
            counts.insert(0, "")
    if counts and populated(counts[0]):
        entry["prefix_received"] = int(counts[0])
    if len(counts) == 2 and populated(counts[1]):
        entry["prefix_accepted"] = int(counts[1])


def _parse_vrf_section(lines: list[str]) -> VrfEntry:
    """Read a router and its optional neighbor table for either address family."""
    entry: VrfEntry | None = None
    header: re.Match[str] | None = None
    for line in _table_lines(lines):
        if router := _ROUTER_ID_RE.match(line):
            if entry is not None or not re.fullmatch(
                r"\d+(?:\.\d+)?", router["local_as"]
            ):
                raise ValueError(f"Invalid BGP router identifier: {line}")
            entry = VrfEntry(router_id=router["router_id"], local_as=router["local_as"])
        elif match := _HEADER_RE.fullmatch(line):
            if entry is None:
                raise ValueError(f"Missing BGP router identifier before: {line}")
            header = match
            entry.setdefault("neighbors", {})
        elif header and entry:
            address, neighbor = _parse_neighbor_row(line, header)
            if address in entry["neighbors"]:
                raise ValueError(f"Duplicate BGP neighbor: {line}")
            entry["neighbors"][address] = neighbor
    if entry is None:
        raise ValueError("Missing BGP router identifier or local AS number")
    return entry


def _split_vrf_sections(output: str, command: str) -> dict[str, list[str]]:
    """Use the default VRF for legacy summaries without a banner."""
    sections: dict[str, list[str]] = {}
    vrf = "default"
    for raw in cli_lines(output, command):
        line = raw.strip()
        if match := _VRF_BANNER_RE.fullmatch(line):
            vrf = match["vrf"]
            if vrf in sections:
                raise ValueError(f"Duplicate BGP VRF: {line}")
            sections[vrf] = []
        elif sections or _ROUTER_ID_RE.match(line):
            sections.setdefault(vrf, []).append(raw)
    if not sections:
        raise ValueError("Missing BGP router identifier or local AS number")
    return sections


@register(
    OS.ARISTA_EOS,
    r"show ipv6 bgp summary vrf (?P<vrf>[^\s|]+)",
    doc_template="show ipv6 bgp summary vrf <vrf>",
)
@register(OS.ARISTA_EOS, "show ipv6 bgp summary")
class ShowIpv6BgpSummaryParser(
    BaseParser[ShowIpv6BgpSummaryResult, "ShowIpv6BgpSummaryResultWithNulls"]
):
    """Parser for 'show ipv6 bgp summary' command on Arista EOS.

    Parses the per-VRF BGP router identifier, local AS, and IPv6 neighbor
    table.  Supports the bannerless form, the single-VRF banner form, and
    multi-VRF output, as well as both combined ``State/PfxRcd`` and split
    ``State PfxRcd PfxAcc`` table column variants.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6BgpSummaryResult:
        """Parse 'show ipv6 bgp summary' output on Arista EOS.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed BGP IPv6 summary information keyed by VRF name.

        Raises:
            ValueError: If required fields cannot be parsed from the output.
        """
        vrf_sections = _split_vrf_sections(output, cls.command)
        vrfs = {name: _parse_vrf_section(lines) for name, lines in vrf_sections.items()}
        return {"vrfs": vrfs}
