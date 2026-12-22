"""Parse IOS-XR `show msdp summary`."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._multicast import labels, present

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_msdp_summary import ResultWithNulls


class Peer(TypedDict):
    """Peer session and counters."""

    as_number: str
    state: str
    uptime_downtime: NotRequired[str]
    resets: int
    name: NotRequired[str]
    active_sas: int
    max_external_sas: NotRequired[int]
    tlv_received: int
    tlv_sent: int


class Result(TypedDict):
    """Global SA limits and peer table."""

    peers: NotRequired[dict[NeighborAddress, Peer]]
    max_external_sas: NotRequired[int]
    current_external_active_sas: NotRequired[int]
    out_of_resource_handling: NotRequired[str]


def _is_address(token: str) -> bool:
    try:
        ip_address(token)
    except ValueError:
        return False
    return True


def _peer(line: str) -> Peer:
    columns = re.split(r"\s{2,}|\t", line)
    if len(columns) >= 9:
        _, asn, state, uptime, resets, name, active, limit, tlvs = columns
    else:
        _, asn, state, uptime, resets, tail = line.split(maxsplit=5)
        name, active, limit, tlvs = tail.rsplit(maxsplit=3)
    received, sent = tlvs.split("/")
    entry: Peer = {
        "as_number": asn,
        "state": state,
        "resets": int(resets),
        "active_sas": int(active),
        "tlv_received": int(received),
        "tlv_sent": int(sent),
    }
    if present(uptime):
        entry["uptime_downtime"] = uptime
    if present(limit):
        entry["max_external_sas"] = int(limit)
    if present(name):
        entry["name"] = name
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show msdp(?: vrf (?P<vrf_name>\S+))? summary",
    doc_template="show msdp [vrf <vrf-name>] summary",
)
class ShowMsdpSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show msdp summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract msdp summary data."""
        lines = [line.strip() for line in output.splitlines()]
        result: Result = {}
        fields = labels(lines)
        if "Maximum External SA's Global" in fields:
            result["max_external_sas"] = int(fields["Maximum External SA's Global"])
        if "Current External Active SAs" in fields:
            result["current_external_active_sas"] = int(
                fields["Current External Active SAs"]
            )
        for line in lines:
            if line.startswith("Out of Resource Handling "):
                result["out_of_resource_handling"] = line.removeprefix(
                    "Out of Resource Handling "
                )
            elif line and _is_address(address := line.split()[0]):
                peers = result.setdefault("peers", {})
                if address in peers:
                    raise ValueError(line)
                peers[address] = _peer(line)
        if not result and "MSDP Peer Status Summary" not in lines:
            raise ValueError("Missing MSDP summary")
        if "MSDP Peer Status Summary" in lines or any(
            line.startswith("Peer Address") for line in lines
        ):
            result.setdefault("peers", {})
        return result
