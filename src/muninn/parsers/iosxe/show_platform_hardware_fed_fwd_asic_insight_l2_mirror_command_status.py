"""Parse IOS-XE FED Insight mirror command status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, MirrorGid, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_mirror_command_status import (  # noqa: E501
        ShowFedInsightL2MirrorCommandStatusResultWithNulls,
    )


class Mirror(TypedDict):
    """Mirror command status."""

    mirror_type: NotRequired[str]
    dest_port_gid: NotRequired[str]
    dest_port_tc: NotRequired[int]


class ShowFedInsightL2MirrorCommandStatusResult(TypedDict):
    """Mirror command status."""

    mirrors: dict[MirrorGid, Mirror]


_HEADER = "mirror_gid mirror_type dest_port_gid dest_port_tc"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_mirror_command_status",
    doc_template=SWITCH_DOC + "l2_mirror_command_status",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_mirror_command_status\((?P<mirror_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_mirror_command_status(<mirror-gid>)",
)
class ShowFedInsightL2MirrorCommandStatusParser(
    BaseParser[
        ShowFedInsightL2MirrorCommandStatusResult,
        "ShowFedInsightL2MirrorCommandStatusResultWithNulls",
    ]
):
    """Parse FED Insight mirror command status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2MirrorCommandStatusResult:
        """Read the reported mirror command status."""
        mirrors: dict[str, Mirror] = {}
        for row in rows(output, _HEADER):
            gid = row.key("mirror_gid")
            add(mirrors, gid, row.entry(Mirror), row.line)
        return {"mirrors": mirrors}
