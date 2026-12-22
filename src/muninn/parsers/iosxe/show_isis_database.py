"""Parser for 'show isis database' command on Cisco IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_database import ShowIsisDatabaseResultWithNulls


DatabaseLevel = Annotated[
    str, SchemaDoc("IS-IS level label, either `Level-1` or `Level-2`.")
]
LspId = Annotated[str, SchemaDoc("IS-IS link state packet ID.")]
InstanceName = Annotated[str, SchemaDoc("IS-IS instance name or number.")]


class IsisLspEntry(TypedDict):
    """Schema for a single IS-IS LSP entry in the database summary.

    Attributes:
        sequence_number: LSP sequence number (hex string).
        checksum: LSP checksum (hex string).
        holdtime: LSP holdtime in seconds.
        holdtime_received: Received holdtime (omitted when local).
        att: Attached bit value.
        p_bit: Partition repair bit value.
        ol: Overload bit value.
        is_local: True if the LSP is locally originated.
    """

    sequence_number: str
    checksum: str
    holdtime: int
    holdtime_received: NotRequired[int]
    att: int
    p_bit: int
    ol: int
    is_local: NotRequired[bool]


class IsisDatabaseInstance(TypedDict):
    """LSPs belonging to a single tag."""

    levels: NotRequired[dict[DatabaseLevel, dict[LspId, IsisLspEntry]]]


class ShowIsisDatabaseResult(TypedDict):
    """Schema for 'show isis database' parsed output.

    Attributes:
        instances: Databases keyed by tag when multiple tags are present.
        tag: IS-IS instance tag for a single database.
        levels: Mapping of level name to LSP entries keyed by LSPID.
    """

    tag: NotRequired[str]
    levels: NotRequired[dict[DatabaseLevel, dict[LspId, IsisLspEntry]]]
    instances: NotRequired[dict[InstanceName, IsisDatabaseInstance]]


# "Tag 1:" or "Tag 64512:" at start of output
_TAG_PATTERN = re.compile(r"^Tag\s+(?P<tag>\S+):\s*$")

# "IS-IS Level-1 Link State Database:" or "IS-IS Level-2 ..."
_LEVEL_HEADER_PATTERN = re.compile(
    r"^IS-IS\s+(?P<level>Level-[12])\s+Link\s+State\s+Database:\s*$"
)

# Column header line (skip it)
_COLUMN_HEADER_PATTERN = re.compile(r"^LSPID\s+LSP\s+Seq\s+Num")

# LSP entry on a single line:
# R1.00-00            * 0x000005A8   0xCD13                 489/*         0/0/0
_LSP_PATTERN = re.compile(
    r"^(?P<lsp_id>\S+\.\d+-\d+)\s+"
    r"(?P<local>\*)?\s*"
    r"(?P<seq>0x[0-9a-fA-F]+)\s+"
    r"(?P<checksum>0x[0-9a-fA-F]+)\s+"
    r"(?P<holdtime>\d+)/(?P<rcvd>\d+|\*)\s+"
    r"(?P<att>\d)/(?P<p>\d)/(?P<ol>\d)\s*$"
)


def _build_lsp_entry(
    seq: str,
    checksum: str,
    holdtime: str,
    rcvd: str,
    att: str,
    p: str,
    ol: str,
    local: str | None,
) -> IsisLspEntry:
    """Construct an LSP entry from parsed regex groups."""
    lsp: IsisLspEntry = {
        "sequence_number": seq,
        "checksum": checksum,
        "holdtime": int(holdtime),
        "att": int(att),
        "p_bit": int(p),
        "ol": int(ol),
    }
    if rcvd and rcvd != "*":
        lsp["holdtime_received"] = int(rcvd)
    if local:
        lsp["is_local"] = True
    return lsp


def _build_result(
    instances: dict[str, IsisDatabaseInstance],
    tag: str | None,
    levels: dict[str, dict[str, IsisLspEntry]],
) -> ShowIsisDatabaseResult:
    """Include only printed tags and level tables."""
    if len(instances) > 1:
        for instance in instances.values():
            if not instance["levels"]:
                del instance["levels"]
        return {"instances": instances}
    if not levels:
        msg = "No IS-IS LSP entries found in output"
        raise ValueError(msg)

    if tag is None:
        return {"levels": levels}
    return {"tag": tag, "levels": levels}


@register(OS.CISCO_IOSXE, "show isis database")
class ShowIsisDatabaseParser(
    BaseParser["ShowIsisDatabaseResult", "ShowIsisDatabaseResultWithNulls"]
):
    """Parser for 'show isis database' command on IOS-XE.

    Parses the IS-IS link state database summary listing LSP headers
    with sequence number, checksum, holdtime, and ATT/P/OL flags.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ISIS,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> "ShowIsisDatabaseResult":
        """Parse 'show isis database' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed LSP data grouped by tag and level.

        Raises:
            ValueError: If no LSP entries found in output.
        """
        instances: dict[str, IsisDatabaseInstance] = {}
        tag: str | None = None
        levels: dict[str, dict[str, IsisLspEntry]] = {}
        current_level: str | None = None

        for line in output.splitlines():
            if not line.strip():
                continue

            # Check for tag line
            tag_match = _TAG_PATTERN.match(line)
            if tag_match:
                tag = tag_match.group("tag")
                levels = instances.setdefault(tag, {"levels": {}})["levels"]
                current_level = None
                continue

            # Check for level header
            level_match = _LEVEL_HEADER_PATTERN.match(line)
            if level_match:
                current_level = level_match.group("level")
                levels.setdefault(current_level, {})
                continue

            # Skip column header
            if _COLUMN_HEADER_PATTERN.match(line):
                continue

            # Try to match an LSP entry
            lsp_match = _LSP_PATTERN.match(line)
            if lsp_match:
                if current_level is None:
                    current_level = "Level-2"
                    levels.setdefault(current_level, {})
                lsp_id = lsp_match.group("lsp_id")
                lsp = _build_lsp_entry(
                    seq=lsp_match.group("seq"),
                    checksum=lsp_match.group("checksum"),
                    holdtime=lsp_match.group("holdtime"),
                    rcvd=lsp_match.group("rcvd"),
                    att=lsp_match.group("att"),
                    p=lsp_match.group("p"),
                    ol=lsp_match.group("ol"),
                    local=lsp_match.group("local"),
                )
                levels[current_level][lsp_id] = lsp

        return _build_result(instances, tag, levels)
