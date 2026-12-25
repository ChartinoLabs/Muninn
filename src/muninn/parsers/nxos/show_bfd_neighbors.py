"""Parser for 'show bfd neighbors' command on NX-OS."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._tables import (
    NUMBER,
    _padded,
    insert,
    number_or_word,
    present,
    raw_lines,
    wrapped,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bfd_neighbors import ShowBfdNeighborsResultWithNulls


class BfdNeighborEntry(TypedDict):
    """Schema for a single BFD neighbor session."""

    our_address: str
    marker: NotRequired[str]
    local_discriminator: NotRequired[int]
    remote_discriminator: NotRequired[int]
    rh_rs: NotRequired[str]
    holddown: NotRequired[int | str]
    holddown_multiplier: NotRequired[int]
    state: NotRequired[str]
    vrf: NotRequired[str]
    session_type: NotRequired[str]
    bsid: NotRequired[str]


class ShowBfdNeighborsResult(TypedDict):
    """Schema for 'show bfd neighbors' parsed output on NX-OS.

    Keyed by neighbor address, then by canonical interface name.
    Multiple sessions to the same neighbor on different interfaces
    are represented as separate entries.
    """

    neighbors: dict[NeighborAddress, dict[LocalInterface, BfdNeighborEntry]]
    total_entries: NotRequired[int]


_ADDRESS = rf"(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+)"
_DATA_LINE_RE = re.compile(
    r"^(?P<marker>\*)?"
    rf"(?P<our_addr>{_ADDRESS})\s+"
    rf"(?P<neigh_addr>{_ADDRESS})\s+"
    rf"(?P<ld>{NUMBER})/(?P<rd>{NUMBER})\s+"
    r"(?P<rh_rs>\S+)\s+"
    rf"(?P<holddown>[^ (]+)(?:\((?P<multiplier>{NUMBER})\))?\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<intf>\S+)\s+"
    r"(?P<vrf>\S+)"
    r"(?:\s+(?P<type>\S+))?(?:\s+(?P<bsid>\S+))?\s*$"
)


_ADDRESSES = "OurAddr NeighAddr"
_SESSION = "LD/RD RH/RS Holdown(mult) State Int Vrf Type"
_LEGACY_HEADER = f"{_ADDRESSES} {_SESSION}"
_BSID_HEADER = f"{_LEGACY_HEADER} BSID"
_HEADINGS = {_ADDRESSES, _SESSION, _LEGACY_HEADER, _BSID_HEADER}


def _data_rows(rows: list[str], heading: str) -> Iterator[str]:
    positions = tuple(m.start() for m in re.finditer(r"\S+", heading))
    data = (row.strip() for row in rows if " ".join(row.split()) not in _HEADINGS)
    # Join a wrapped type only to the preceding timer row, never to another peer.
    if positions:
        prefix = rf"\*?{_ADDRESS} +{_ADDRESS} +" if "BSID" in heading else ""
        tail = r" +[^ :]+ +[^ :]+" if "BSID" in heading else r" +[^ :]+"
        pattern = rf"{prefix}{NUMBER}/{NUMBER}(?: +\S+){{5}}{tail}"
        data = wrapped(data, pattern)
    for row in data:
        tokens = row.split()
        if positions and len(positions) - 3 <= len(tokens) < len(positions):
            # Use the fixed offsets only for padded rows. Earlier counters can
            # change width, so also recognize a blank type relative to the VRF.
            starts = [m.start() for m in re.finditer(r"\S+", row)]
            if (
                len(tokens) == 9
                and starts[-1] - starts[-2] >= positions[-1] - positions[-3]
            ):
                tokens.insert(-1, "-")
            elif starts[-1] >= positions[-3]:
                tokens = _padded(row, positions).split()
        yield " ".join(tokens)


def _sessions(output: str) -> Iterator[re.Match[str]]:
    rows = raw_lines(output)
    heading = next(
        (
            row.strip()
            for row in rows
            if " ".join(row.split()) in {_SESSION, _BSID_HEADER}
        ),
        "",
    )
    legacy = re.match(
        r"(?:\S*[#>]\s*)?show bfd neighbors?\s*$", output.lstrip(), re.I | re.M
    )
    data = wrapped(_data_rows(rows, heading), rf"{_ADDRESS} {_ADDRESS}")
    for line in wrapped(data, _DATA_LINE_RE.pattern):
        if match := _DATA_LINE_RE.fullmatch(line):
            if not present(match["intf"]) and heading and not legacy:
                raise ValueError(f"Missing BFD interface: {line}")
            yield match
        elif heading and not legacy:
            # The released one-line table permits unrelated console text.
            raise ValueError(f"Invalid BFD session: {line}")


def _session_fields(m: re.Match[str]) -> BfdNeighborEntry:
    entry = BfdNeighborEntry(our_address=m["our_addr"])
    if present(m["rh_rs"]):
        entry["rh_rs"] = m["rh_rs"]
    if present(m["state"]):
        entry["state"] = m["state"]
    if present(m["vrf"]):
        entry["vrf"] = m["vrf"]
    if present(m["type"]):
        entry["session_type"] = m["type"]
    if present(m["bsid"]):
        entry["bsid"] = m["bsid"]
    if m["marker"]:
        entry["marker"] = m["marker"]
    return entry


@register(OS.CISCO_NXOS, "show bfd ipv4 neighbors")
@register(OS.CISCO_NXOS, "show bfd ipv6 neighbors")
@register(OS.CISCO_NXOS, "show bfd neighbor")
@register(OS.CISCO_NXOS, "show bfd neighbors")
class ShowBfdNeighborsParser(
    BaseParser["ShowBfdNeighborsResult", "ShowBfdNeighborsResultWithNulls"]
):
    """Parser for 'show bfd neighbors' command on NX-OS.

    Parses BFD neighbor session information from tabular output.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBfdNeighborsResult:
        """Parse 'show bfd neighbors' output on NX-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed BFD neighbors keyed by neighbor address, then interface.

        Raises:
            ValueError: If no BFD neighbors found in output.
        """
        neighbors: dict[str, dict[str, BfdNeighborEntry]] = {}

        for m in _sessions(output):
            neigh_addr = m.group("neigh_addr")
            interface = canonical_interface_name(m.group("intf"), os=OS.CISCO_NXOS)

            entry = _session_fields(m)
            if present(m["ld"]):
                entry["local_discriminator"] = int(m["ld"])
            if present(m["multiplier"]):
                entry["holddown_multiplier"] = int(m["multiplier"])
            if present(m["rd"]):
                entry["remote_discriminator"] = int(m["rd"])
            if present(m["holddown"]):
                entry["holddown"] = number_or_word(m["holddown"])
            insert(neighbors.setdefault(neigh_addr, {}), interface, entry)

        if not neighbors:
            msg = "No BFD neighbors found in output"
            raise ValueError(msg)

        return {"neighbors": neighbors}
