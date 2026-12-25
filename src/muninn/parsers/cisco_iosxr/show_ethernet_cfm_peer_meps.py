"""Parse IOS-XR show ethernet cfm peer meps."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines, number
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ethernet_cfm_peer_meps import ResultWithNulls


DomainName = Annotated[str, SchemaDoc("CFM maintenance domain name.")]
ServiceName = Annotated[str, SchemaDoc("CFM service name.")]
MepId = Annotated[str, SchemaDoc("Maintenance endpoint ID.")]


class Peer(TypedDict):
    """Peer MEP status and counters."""

    status: str
    mac_address: NotRequired[str]
    port: NotRequired[str]
    up_downtime: NotRequired[str]
    ccm_received: NotRequired[int]
    sequence_errors: NotRequired[int]
    rdi: NotRequired[int]
    errors: NotRequired[int]


class Mep(TypedDict):
    """Local maintenance endpoint and its peer table."""

    direction: str
    interface: str
    peers: dict[MepId, Peer]


class Service(TypedDict):
    """Domain level and local endpoints for one service."""

    level: int
    meps: NotRequired[dict[MepId, Mep]]


class Result(TypedDict):
    """CFM services by domain and service name."""

    domains: dict[DomainName, dict[ServiceName, Service]]


def _peer(row: re.Match[str], rule: str) -> Peer:
    peer = Peer(status=row[1])
    if not placeholder(row[3]):
        if not re.fullmatch(MAC_ADDRESS, row[3]):
            raise ValueError(row[0])
        peer["mac_address"] = row[3]
    data = row[4]
    fields = data.split()
    if len(fields) != 6:
        # The rows vary by one space before ID. Anchor the rule at the MAC.
        columns = list(re.finditer(r"-+", rule))
        offset = columns[2].end()
        fields = [
            data[col.start() - offset : col.end() - offset].strip()
            for col in columns[3:]
        ]
        if "".join(fields) != "".join(data.split()):
            raise ValueError(row[0])
    port, uptime, *counters = fields
    if port and not placeholder(port):
        peer["port"] = port
    if uptime and not placeholder(uptime):
        peer["up_downtime"] = uptime
    for key, value in zip(
        ("ccm_received", "sequence_errors", "rdi", "errors"), counters, strict=True
    ):
        if value and not placeholder(value):
            peer[key] = number(value, row[0])
    return peer


def _meps(lines: Lines, service: Service) -> None:
    while header := lines.take(rf"(\S+) MEP on ({INTERFACE_NAME}) MEP-ID (\d+)"):
        meps = service.setdefault("meps", {})
        check_new(meps, header[3], header[0])
        lines.require("=+")
        lines.require(
            r"St\s+ID MAC Address\s+Port\s+Up/Downtime\s+CcmRcvd SeqErr\s+RDI Error"
        )
        rule = lines.require(r"-+(?:\s+-+){8}")
        mep = Mep(
            direction=header[1],
            interface=canonical_interface_name(header[2], os=OS.CISCO_IOSXR),
            peers={},
        )
        while row := lines.take(r"(\S+)\s+(\d+)\s+(\S+)(\s+.*)"):
            check_new(mep["peers"], row[2], row[0])
            mep["peers"][row[2]] = _peer(row, rule[0])
        meps[header[3]] = mep


@register(OS.CISCO_IOSXR, "show ethernet cfm peer meps")
class ShowEthernetCfmPeerMepsParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show ethernet cfm peer meps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Keep services whose heading has no local MEP block."""
        lines = l2_lines(output)
        if lines.take("Flags:"):
            while lines.take(r"\S+ - .+"):
                pass
        result = Result(domains={})
        while lines.line:
            header = lines.require(r"Domain (\S+) \(level (\d+)\), Service (\S+)")
            services = result["domains"].setdefault(header[1], {})
            check_new(services, header[3], header[0])
            service = Service(level=int(header[2]))
            _meps(lines, service)
            services[header[3]] = service
        if not result["domains"]:
            raise ValueError("Missing CFM domains")
        return result
