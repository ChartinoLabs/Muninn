"""Parse Fortinet FortiOS 'get hardware nic <nic-name>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    number,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_hardware_nic_nic_name import (
        GetHardwareNicNicNameResultWithNulls,
    )

MemberIndex = Annotated[str, SchemaDoc("Member port index including leading zeros.")]


class Link(TypedDict, total=False):
    """NIC settings and reported link state."""

    admin: str
    netdev_status: str
    autonego_setting: int
    link_setting: int
    speed_setting: int | str
    duplex_setting: int | str
    speed: int | str
    duplex: str
    link_status: str


class Counters(TypedDict, total=False):
    """NIC traffic and fragmentation counters."""

    rx_pkts: int
    rx_bytes: int
    tx_pkts: int
    tx_bytes: int
    host_rx_pkts: int
    host_rx_bytes: int
    host_tx_pkts: int
    host_tx_bytes: int
    host_tx_dropped: int
    frag_tx_create: int
    frag_tx_ok: int
    frag_tx_drop: int


class GetHardwareNicNicNameResult(TypedDict, total=False):
    """NIC hardware details and statistics."""

    description: str
    driver_name: str
    board: str
    lif_id: str
    lif_oid: str
    netdev_oid: str
    current_hwaddr: str
    permanent_hwaddr: str
    link: Link
    counters: Counters
    member_ports: dict[MemberIndex, str]


def _field(section: dict, schema: type, row: str) -> None:
    if address := re.fullmatch(r"(Current_HWaddr|Permanent_HWaddr)\s+(\S+)", row):
        key, value = address.groups()
        if populated(value) and not re.fullmatch(MAC_ADDRESS_COLON, value):
            raise ValueError(f"Invalid hardware address: {row}")
    else:
        key, value = match_row(r"([^:]+?)\s*:\s*(.*)", row).groups()
    key = key.replace("FragTx", "frag_tx_").lower().replace(" ", "_")
    if key not in schema.__annotations__ or key in {"link", "counters", "member_ports"}:
        raise ValueError(f"Unexpected NIC field: {row}")
    if populated(value):
        numeric = schema.__annotations__[key] is int or (
            key in {"speed", "speed_setting", "duplex_setting"} and value.isdecimal()
        )
        insert(section, key, number(value, row) if numeric else value, row)


@register(
    OS.FORTINET_FORTIOS,
    r"get hardware nic (?P<nic_name>[^\s|]+)",
    doc_template="get hardware nic <nic-name>",
)
class GetHardwareNicNicNameParser(
    BaseParser[GetHardwareNicNicNameResult, "GetHardwareNicNicNameResultWithNulls"]
):
    """Parse 'get hardware nic <nic-name>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> GetHardwareNicNicNameResult:
        """Read adapter, link, counter, and member port sections."""
        result = GetHardwareNicNicNameResult()
        section = cast(dict, result)
        schema: type = GetHardwareNicNicNameResult
        for row in lines(output):
            if re.fullmatch(r"=+ Link Status =+", row):
                section = {}
                insert(cast(dict, result), "link", section, row)
                schema = Link
            elif re.fullmatch(r"=+ Counters =+", row):
                section = {}
                insert(cast(dict, result), "counters", section, row)
                schema = Counters
            elif re.fullmatch(r"Member Ports\s*:", row):
                section = {}
                insert(cast(dict, result), "member_ports", section, row)
                schema = dict
            elif schema is dict:
                index, name = match_row(r"\[(\d+)\]:\s+(\S+)", row).groups()
                insert(section, index, name, row)
            else:
                _field(section, schema, row)
        if not result or not section:
            raise ValueError(f"Incomplete NIC output: {output}")
        return result
