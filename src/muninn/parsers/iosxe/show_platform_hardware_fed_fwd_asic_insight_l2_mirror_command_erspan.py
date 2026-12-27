"""Parse IOS-XE FED Insight ERSPAN mirror commands."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    MirrorGid,
    counter_data,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_mirror_command_erspan import (  # noqa: E501
        ShowFedInsightL2MirrorCommandErspanResultWithNulls,
    )


class Mirror(TypedDict):
    """ERSPAN mirror commands."""

    dest_port_tc: NotRequired[int]
    dest_port_gid: NotRequired[str]
    probability: NotRequired[float]
    source_mac: NotRequired[str]
    dest_mac: NotRequired[str]
    vlan_tag: NotRequired[int]
    source_ip: NotRequired[str]
    dest_ip: NotRequired[str]
    dest_port: NotRequired[int]
    ttl: NotRequired[int]
    counter_data: NotRequired[list[int]]


class ShowFedInsightL2MirrorCommandErspanResult(TypedDict):
    """ERSPAN mirror commands."""

    mirrors: dict[MirrorGid, Mirror]


_HEADER = (
    "mirror_gid dest_port_tc dest_port_gid probability source_mac dest_mac "
    "vlan_tag source_ip dest_ip dest_port ttl counter_data"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_mirror_command_erspan\((?P<mirror_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_mirror_command_erspan(<mirror-gid>)",
)
class ShowFedInsightL2MirrorCommandErspanParser(
    BaseParser[
        ShowFedInsightL2MirrorCommandErspanResult,
        "ShowFedInsightL2MirrorCommandErspanResultWithNulls",
    ]
):
    """Parse FED Insight ERSPAN mirror commands."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2MirrorCommandErspanResult:
        """Read the reported ERSPAN mirror commands."""
        mirrors: dict[str, Mirror] = {}
        for row in rows(output, _HEADER):
            gid = row.key("mirror_gid")
            add(mirrors, gid, row.entry(Mirror, counter_data=counter_data), row.line)
        return {"mirrors": mirrors}
