"""Parse IOS-XE show cts keystore output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_keystore import ShowCtsKeystoreResultWithNulls


RecordIndex = Annotated[str, SchemaDoc("Keystore record index.")]
RecordType = Annotated[str, SchemaDoc("Record type code in the keystore legend.")]


class Record(TypedDict):
    """Keystore record type and name."""

    type: str
    name: NotRequired[str]


class ShowCtsKeystoreResult(TypedDict):
    """Keystore implementation, type legend, and indexed records."""

    keystore: str
    record_types: dict[RecordType, str]
    records: dict[RecordIndex, Record]


@register(OS.CISCO_IOSXE, "show cts keystore")
class ShowCtsKeystoreParser(
    BaseParser[ShowCtsKeystoreResult, "ShowCtsKeystoreResultWithNulls"]
):
    """Parse show cts keystore."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsKeystoreResult:
        """Read show cts keystore output."""
        lines = Lines.cts(output, "show cts keystore")
        result = ShowCtsKeystoreResult(
            keystore=lines.expect(r"Using (.+)\.")[1], record_types={}, records={}
        )
        legend = lines.expect(r"Keystore contains the following records \((.+)\):")
        for part in legend[1].split(", "):
            code, sep, label = part.partition("=")
            if not code or not sep or not label:
                raise ValueError(f"Invalid keystore legend: {legend[0]}")
            add(result["record_types"], code, label, legend[0])
        lines.expect(r"Index\s+Type\s+Name")
        lines.expect(r"-+\s+-+\s+-+")
        while lines.rows:
            row = lines.expect(r"(\d+)\s+(\S+)(?:\s+(.+))?")
            record = Record(type=row[2])
            if row[3] and has_value(row[3]):
                record["name"] = row[3]
            add(result["records"], row[1], record, row[0])
        if not result["records"]:
            raise ValueError("Missing keystore records")
        return result
