"""Parse IOS-XE FED Insight trap status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import boolean
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_s1_trap_status import (  # noqa: E501
        ShowFedInsightS1TrapStatusResultWithNulls,
    )

TrapType = Annotated[str, SchemaDoc("Trap type.")]


class Trap(TypedDict):
    """Trap direction and punt settings."""

    direction: NotRequired[str]
    priority: NotRequired[int]
    traffic_class: NotRequired[int]
    l2_punt_oid: NotRequired[str]
    skip_inject_up: NotRequired[bool]
    skip_p2p: NotRequired[bool]
    overwrite_phb: NotRequired[bool]


class ShowFedInsightS1TrapStatusResult(TypedDict):
    """Trap status."""

    traps: dict[TrapType, Trap]


_HEADER = (
    "trap_type direction priority traffic_class l2_punt_oid skip_inject_up skip_p2p "
    "overwrite_phb"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"s1_trap_status\(\)",
    doc_template=SWITCH_DOC + "s1_trap_status()",
)
class ShowFedInsightS1TrapStatusParser(
    BaseParser[
        ShowFedInsightS1TrapStatusResult, "ShowFedInsightS1TrapStatusResultWithNulls"
    ]
):
    """Parse FED Insight trap status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightS1TrapStatusResult:
        """Read trap status."""
        traps: dict[str, Trap] = {}
        for row in rows(output, _HEADER):
            name = row.key("trap_type", r"\S+")
            trap = row.entry(
                Trap, skip_inject_up=boolean, skip_p2p=boolean, overwrite_phb=boolean
            )
            add(traps, name, trap, row.line)
        return {"traps": traps}
