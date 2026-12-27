"""Parse IOS-XE FED NetFlow TCAM ACL regions."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fed_asic import SWITCH, Asic, rows
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    is_placeholder,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_tcam_table_nfl_acl import (  # noqa: E501
        ShowFedAsicNflAclResultWithNulls,
    )


RegionName = Annotated[str, SchemaDoc("TCAM region name.")]
Taq = Annotated[str, SchemaDoc("TAQ number.")]
Index = Annotated[str, SchemaDoc("TCAM entry index.")]
Mask = Annotated[str, SchemaDoc("Mask number.")]


class TcamEntry(TypedDict):
    """Entry coordinates, flags, and masks."""

    a: NotRequired[int]
    c: NotRequired[int]
    status: NotRequired[str]
    start_f: NotRequired[int]
    start_a: NotRequired[int]
    skip_f: NotRequired[int]
    skip_a: NotRequired[int]
    masks: dict[Mask, str]


class Region(TypedDict):
    """Region ID, type, and entries by TAQ and index."""

    region_id: str
    type: NotRequired[int | str]
    entries: dict[Taq, dict[Index, TcamEntry]]


class ShowFedAsicNflAclResult(TypedDict):
    """NetFlow ACL regions by ASIC."""

    asics: dict[Asic, dict[RegionName, Region]]


_REGION = r"Printing entries for region (\S+) \((\d+)\) type (\S+) asic (\d+)"
_ENTRY = (
    rf"TAQ-(\d+) Index-(\d+) \(A:({NUMBER}),C:({NUMBER})\) (\S+) "
    rf"StartF-({NUMBER}) StartA-({NUMBER}) SkipF-({NUMBER}) SkipA-({NUMBER})"
)


def _region(header: re.Match[str], body: list[str]) -> Region:
    kind = header[3]
    region = Region(region_id=header[2], entries={})
    if not is_placeholder(kind):
        region["type"] = int(kind) if kind.isdecimal() else kind
    for row, values in blocks(body, _ENTRY):
        masks: dict[str, str] = {}
        for line in values:
            if not (
                mask := re.fullmatch(
                    rf"Mask(\d+)\s+([\da-fA-F]+(?::[\da-fA-F]+)*|{PLACEHOLDER})", line
                )
            ):
                raise ValueError(f"Invalid ACL mask: {line}")
            add(masks, mask[1], mask[2], line)
        if not masks:
            raise ValueError(f"Missing mask: {row[0]}")
        item = entry(
            TcamEntry,
            "a c status start_f start_a skip_f skip_a",
            list(row.groups()[2:]),
            row[0],
        )
        item["masks"] = {k: v for k, v in masks.items() if not is_placeholder(v)}
        add(region["entries"].setdefault(row[1], {}), row[2], item, row[0])
    return region


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource tcam table nfl_acl format 0",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource tcam "
        "table nfl_acl format 0"
    ),
)
class ShowFedAsicNflAclParser(
    BaseParser[ShowFedAsicNflAclResult, "ShowFedAsicNflAclResultWithNulls"]
):
    """Parse FED NetFlow TCAM ACL regions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicNflAclResult:
        """Read NetFlow TCAM ACL regions."""
        asics: dict[str, dict[str, Region]] = {}
        for header, body in blocks(rows(output), _REGION):
            add(
                asics.setdefault(header[4], {}),
                header[1],
                _region(header, body),
                header[0],
            )
        if not asics:
            raise ValueError("Missing NetFlow ACL regions")
        return {"asics": asics}
