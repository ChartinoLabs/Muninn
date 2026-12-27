"""Parse IOS-XE FED SGACL cell details."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_acl import AsicNumber
from ._fields import cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_sgacl_cell import (
        ShowFedAclSgaclCellResultWithNulls,
    )


class Asic(TypedDict, total=False):
    """Cell and counter object IDs."""

    cell_oid: str
    counter_oid: str


class ShowFedAclSgaclCellResult(TypedDict):
    """SGACL cell metadata and per-ASIC objects."""

    monitor_mode: NotRequired[int]
    acl_cg_id: NotRequired[str]
    protocol: NotRequired[str]
    asics: dict[AsicNumber, Asic]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"sgacl cell (?P<sgt>[^\s|]+) (?P<dgt>[^\s|]+)",
    doc_template="show platform software fed switch <switch> acl sgacl cell "
    "<sgt> <dgt>",
)
class ShowFedAclSgaclCellParser(
    BaseParser[ShowFedAclSgaclCellResult, "ShowFedAclSgaclCellResultWithNulls"]
):
    """Parse FED SGACL cell details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclSgaclCellResult:
        """Read FED SGACL cell details."""
        lines = Lines.from_rows(cli_lines(output))
        # The CLI spells the first label "monintor mode".
        result = ShowFedAclSgaclCellResult(asics={})
        if mode := lines.expect(rf"monintor mode:\s*{NUMBER}")[1]:
            result["monitor_mode"] = int(mode)
        if group := lines.expect(rf"ACL CG_ID:\s*(?:(-?\d+)|{PLACEHOLDER})")[1]:
            result["acl_cg_id"] = group
        if protocol := lines.value(r"Protocol:\s*(.+)"):
            result["protocol"] = protocol
        seen: set[tuple[str, str]] = set()
        while lines.rows:
            row = lines.expect(r"(?i:asic) Num:\s*(\d+)\s+(Cell|Counter) OID:\s*(\S+)")
            if (row[1], row[2]) in seen:
                raise ValueError(f"Duplicate ASIC object: {row[0]}")
            seen.add((row[1], row[2]))
            entry = result["asics"].setdefault(row[1], {})
            if has_value(row[3]):
                key = "cell_oid" if row[2] == "Cell" else "counter_oid"
                entry[key] = row[3]
        if not result["asics"]:
            raise ValueError("Missing SGACL cell objects")
        return result
