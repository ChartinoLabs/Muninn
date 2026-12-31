"""Parse Huawei SmartAX display ont version summary output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    BREAK,
    columns,
    fields,
    insert,
    lines,
    match,
    present,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_version_summary import (
        DisplayOntVersionSummaryResultWithNulls,
    )

AccessType = Annotated[str, SchemaDoc("PON access type.")]
VendorId = Annotated[str, SchemaDoc("Vendor ID.")]
Model = Annotated[str, SchemaDoc("ONT model.")]
Version = Annotated[str, SchemaDoc("ONT software version.")]


class Counts(TypedDict, total=False):
    """ONT counts for a software release."""

    online: int
    offline: int


class DisplayOntVersionSummaryResult(TypedDict):
    """Reported totals and version counts by access type, vendor and model."""

    configured: NotRequired[int]
    online: NotRequired[int]
    offline: NotRequired[int]
    unregistered: NotRequired[int]
    access_types: dict[AccessType, dict[VendorId, dict[Model, dict[Version, Counts]]]]


_TOTALS = {
    "The number of configured ONT": "configured",
    "The number of online ONT": "online",
    "The number of offline ONT": "offline",
    "The number of no registered ONT": "unregistered",
}


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont version summary (?P<port>\d+)",
    doc_template="display ont version summary <port>",
)
class DisplayOntVersionSummaryParser(
    BaseParser[
        DisplayOntVersionSummaryResult, "DisplayOntVersionSummaryResultWithNulls"
    ]
):
    """Parse display ont version summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntVersionSummaryResult:
        """Read the reported ont version summary data."""
        rows = lines(output, BREAK)
        start = next(
            (i for i, row in enumerate(rows) if row.startswith("Access ")), len(rows)
        )
        counts = fields(
            rows[:start],
            _TOTALS,
            configured=int,
            online=int,
            offline=int,
            unregistered=int,
        )
        result = cast(DisplayOntVersionSummaryResult, dict(counts, access_types={}))
        for row in table(
            rows[start:],
            "Access Vendor ONT Model Software Online Offline",
            "Type ID Version Number Number",
        ):
            found = match(r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)", row)
            if not all(present(key) for key in found.groups()[:4]):
                raise ValueError(f"Missing version identifier: {row}")
            values = found[5].split()
            if len(values) == 1:
                # Allow for slightly shifted values under either count heading.
                middle = (
                    rows[start].index("Online") + rows[start].index("Offline")
                ) // 2
                missing = 0 if found.start(5) > middle else 1
                values.insert(missing, "")
            data = columns(row, values, ("online", "offline"), online=int, offline=int)
            vendors = result["access_types"].setdefault(found[1], {})
            versions = vendors.setdefault(found[2], {}).setdefault(found[3], {})
            insert(versions, found[4], cast(Counts, data), row)
        return result
