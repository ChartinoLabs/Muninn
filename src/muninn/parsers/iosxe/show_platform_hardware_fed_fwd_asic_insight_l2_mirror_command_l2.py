"""Parse IOS-XE FED Insight Layer 2 mirror commands."""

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
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_mirror_command_l2 import (  # noqa: E501
        ShowFedInsightL2MirrorCommandL2ResultWithNulls,
    )


class Mirror(TypedDict):
    """Layer 2 mirror commands."""

    dest_port_gid: NotRequired[str]
    dest_port_tc: NotRequired[int]
    probability: NotRequired[float]
    source_mac: NotRequired[str]
    dest_mac: NotRequired[str]
    vlan_tag: NotRequired[int]
    admit_counter_data: NotRequired[list[int]]
    drop_counter_data: NotRequired[list[int]]


class ShowFedInsightL2MirrorCommandL2Result(TypedDict):
    """Layer 2 mirror commands."""

    mirrors: dict[MirrorGid, Mirror]


_HEADER = (
    "mirror_gid dest_port_gid dest_port_tc probability source_mac dest_mac "
    "vlan_tag admit_counter_data drop_counter_data"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_mirror_command_l2",
    doc_template=SWITCH_DOC + "l2_mirror_command_l2",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_mirror_command_l2\((?P<mirror_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_mirror_command_l2(<mirror-gid>)",
)
class ShowFedInsightL2MirrorCommandL2Parser(
    BaseParser[
        ShowFedInsightL2MirrorCommandL2Result,
        "ShowFedInsightL2MirrorCommandL2ResultWithNulls",
    ]
):
    """Parse FED Insight Layer 2 mirror commands."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2MirrorCommandL2Result:
        """Read the reported Layer 2 mirror commands."""
        mirrors: dict[str, Mirror] = {}
        for row in rows(output, _HEADER):
            gid = row.key("mirror_gid")
            add(
                mirrors,
                gid,
                row.entry(
                    Mirror,
                    admit_counter_data=counter_data,
                    drop_counter_data=counter_data,
                ),
                row.line,
            )
        return {"mirrors": mirrors}
