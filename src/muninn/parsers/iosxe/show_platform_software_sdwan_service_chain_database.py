"""Parse IOS-XE SD-WAN service chain database details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import PLACEHOLDER
from ._fields import add
from ._security import Lines, has_value
from .show_platform_software_sdwan_service_chain_database_summary import (
    ChainName,
    VrfId,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_sdwan_service_chain_database import (
        ShowPlatformSoftwareSdwanServiceChainDatabaseResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("Service name in the chain.")]
PairNumber = Annotated[str, SchemaDoc("HA pair number.")]


class Endpoint(TypedDict, total=False):
    """Transport interface, address, and state for one direction."""

    interface: str
    ip_address: str
    state: str
    currently_active: bool


class Transport(TypedDict, total=False):
    """Transport role and endpoints for an HA pair."""

    role: str
    tx: Endpoint
    rx: Endpoint


class Service(TypedDict, total=False):
    """Service state and transport pairs."""

    state: str
    ha_pairs: dict[PairNumber, Transport]


class Chain(TypedDict, total=False):
    """Service chain with ordered service sequences."""

    label: str
    state: str
    services: dict[ServiceName, dict[SequenceNumber, Service]]


class ShowPlatformSoftwareSdwanServiceChainDatabaseResult(TypedDict):
    """Service chains by VRF and chain name."""

    vrfs: dict[VrfId, dict[ChainName, Chain]]


_ENDPOINT = (
    rf"\s+\(\s*([^,]*?)\s*,\s*({IPV4_ADDRESS}|{PLACEHOLDER})?\s*\):\s*([^*]*?)\s*(\*?)"
)


def _endpoint(row: re.Match[str]) -> Endpoint:
    interface, address, state, marker = row.groups("")[-4:]
    entry = Endpoint()
    if has_value(interface):
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if has_value(address):
        entry["ip_address"] = address
    if has_value(state):
        entry["state"] = state
    if marker:
        entry["currently_active"] = True
    return entry


def _transport(lines: Lines) -> Transport:
    pair = Transport()
    if tx := lines.take(r"(\S+)\s+Tx" + _ENDPOINT):
        if has_value(tx[1]):
            pair["role"] = tx[1]
        pair["tx"] = _endpoint(tx)
    if rx := lines.take("Rx" + _ENDPOINT):
        pair["rx"] = _endpoint(rx)
    if not pair:
        raise ValueError(f"Expected transport details before: {lines.next_line}")
    return pair


def _service(state: str, lines: Lines) -> Service:
    service = Service()
    if has_value(state):
        service["state"] = state
    while pair := lines.take(r"Transport HA pair-(\d+):"):
        add(service.setdefault("ha_pairs", {}), pair[1], _transport(lines), pair[0])
    return service


def _chain(header: re.Match[str], lines: Lines) -> Chain:
    entry = Chain()
    if has_value(header[3]):
        entry["label"] = header[3]
    if has_value(header[4]):
        entry["state"] = header[4]
    if lines.take("Services:"):
        services: dict[str, dict[str, Service]] = {}
        while row := lines.take(r"(\S+),\s*State:\s*(.+)"):
            sequence = lines.expect(r"Sequence\s+(\d+)")
            add(
                services.setdefault(row[1], {}),
                sequence[1],
                _service(row[2], lines),
                row[0],
            )
        if not services:
            raise ValueError(f"Missing service before: {lines.next_line}")
        entry["services"] = services
    return entry


@register(OS.CISCO_IOSXE, "show platform software sdwan service-chain database")
class ShowPlatformSoftwareSdwanServiceChainDatabaseParser(
    BaseParser[
        ShowPlatformSoftwareSdwanServiceChainDatabaseResult,
        "ShowPlatformSoftwareSdwanServiceChainDatabaseResultWithNulls",
    ]
):
    """Parse SD-WAN service chain database details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSdwanServiceChainDatabaseResult:
        """Read SD-WAN service chain database details."""
        lines = Lines(output, cls.command)
        lines.expect(r"Legend: \* - Currently Active")
        lines.expect("-+")
        lines.expect("SDWAN Service-chain database details")
        lines.expect("-+")
        result = ShowPlatformSoftwareSdwanServiceChainDatabaseResult(vrfs={})
        while lines.rows:
            header = lines.expect(
                r"Chain-Name:\s*(\S+),\s*VRF:\s*(\d+),"
                r"\s*Label:\s*([^,]+),\s*State:\s*(.+)"
            )
            add(
                result["vrfs"].setdefault(header[2], {}),
                header[1],
                _chain(header, lines),
                header[0],
            )
        if not result["vrfs"]:
            raise ValueError("Missing service chains")
        return result
