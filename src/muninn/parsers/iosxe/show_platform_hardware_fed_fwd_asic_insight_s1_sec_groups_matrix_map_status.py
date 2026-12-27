"""Parse IOS-XE FED Insight security group matrix entries."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import boolean
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, rows
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_s1_sec_groups_matrix_map_status import (  # noqa: E501
        ShowFedInsightS1SecGroupsMatrixMapStatusResultWithNulls,
    )

Sgt = Annotated[str, SchemaDoc("Source security group tag.")]
Dgt = Annotated[str, SchemaDoc("Destination security group tag.")]


class Cell(TypedDict):
    """Matrix cell ACL identifiers and counters."""

    monitor_mode: NotRequired[bool]
    bincode: NotRequired[str]
    acl_oid: NotRequired[str]
    acl_cookie: NotRequired[str]
    cell_counter_oid: NotRequired[str]
    permit_counter: NotRequired[int]
    deny_counter: NotRequired[int]


class ShowFedInsightS1SecGroupsMatrixMapStatusResult(TypedDict):
    """Security group matrix entries."""

    ip_versions: dict[AddressFamily, dict[Sgt, dict[Dgt, Cell]]]


_HEADER = (
    "sgt dgt ip_version monitor_mode bincode acl_oid acl_cookie cell_counter_oid "
    "permit_counter deny_counter"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"s1_sec_groups_matrix_map_status\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "s1_sec_groups_matrix_map_status(<devid>)",
)
class ShowFedInsightS1SecGroupsMatrixMapStatusParser(
    BaseParser[
        ShowFedInsightS1SecGroupsMatrixMapStatusResult,
        "ShowFedInsightS1SecGroupsMatrixMapStatusResultWithNulls",
    ]
):
    """Parse FED Insight security group matrix entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightS1SecGroupsMatrixMapStatusResult:
        """Read security group matrix entries."""
        result = ShowFedInsightS1SecGroupsMatrixMapStatusResult(ip_versions={})
        for row in rows(output, _HEADER):
            version = result["ip_versions"].setdefault(
                row.key("ip_version", r"\S+"), {}
            )
            source = version.setdefault(row.key("sgt"), {})
            dest = row.key("dgt")
            # The shared reader preserves NONE for modes, but this is a flag.
            if is_placeholder(row.fields["monitor_mode"]):
                del row.fields["monitor_mode"]
            add(source, dest, row.entry(Cell, monitor_mode=boolean), row.line)
        return result
