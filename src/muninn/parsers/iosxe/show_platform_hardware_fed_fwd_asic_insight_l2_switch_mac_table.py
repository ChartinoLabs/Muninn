"""Parse IOS-XE FED Insight MAC destinations by switch."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, SwitchGid, rows
from muninn.parsers.iosxe._fields import add
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_switch_mac_table import (  # noqa: E501
        ShowFedInsightL2SwitchMacTableResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("MAC address in colon notation.")]


class Destination(TypedDict):
    """MAC forwarding and aging information."""

    dest_type: NotRequired[str]
    dest_gid: NotRequired[str]
    dest_cookie: NotRequired[str]
    aging: NotRequired[str]
    switch_cookie: NotRequired[str]


class ShowFedInsightL2SwitchMacTableResult(TypedDict):
    """MAC destinations by switch."""

    switches: dict[SwitchGid, dict[MacAddress, Destination]]


_HEADER = "switch_gid mac_address dest_type dest_gid dest_cookie aging switch_cookie"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_switch_mac_table",
    doc_template=SWITCH_DOC + "l2_switch_mac_table",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_switch_mac_table\((?P<vlan_or_switch_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_switch_mac_table(<vlan-or-switch-gid>)",
)
class ShowFedInsightL2SwitchMacTableParser(
    BaseParser[
        ShowFedInsightL2SwitchMacTableResult,
        "ShowFedInsightL2SwitchMacTableResultWithNulls",
    ]
):
    """Parse FED Insight MAC destinations by switch."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2SwitchMacTableResult:
        """Read the reported MAC destinations by switch."""
        switches: dict[str, dict[str, Destination]] = {}
        for row in rows(output, _HEADER):
            addresses = switches.setdefault(row.key("switch_gid"), {})
            mac = row.key("mac_address", MAC_ADDRESS_COLON)
            add(addresses, mac, row.entry(Destination), row.line)
        return {"switches": switches}
