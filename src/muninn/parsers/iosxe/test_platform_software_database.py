"""Parse IOS-XE operational database records."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import command_body
from ._fields import add, is_placeholder
from ._qfp_fields import flag
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.test_platform_software_database import (
        TestPlatformSoftwareDatabaseResultWithNulls,
    )

RecordIndex = Annotated[str, SchemaDoc("Table record index.")]
FieldName = Annotated[str, SchemaDoc("Database field path as printed.")]


class DatabaseField(TypedDict):
    """A numbered database field, including explicitly blank fields."""

    index: int
    value: NotRequired[str | bool | int | float]


class TestPlatformSoftwareDatabaseResult(TypedDict):
    """Fields indexed by record and database path."""

    records: dict[RecordIndex, dict[FieldName, DatabaseField]]


def _value(name: str, text: str) -> str | bool | int | float:
    if name == "name":
        return canonical_interface_name(text, os=OS.CISCO_IOSXE)
    if name in {
        "date",
        "vendor_rev",
        "serial_no",
        "vendor_part",
        "cname",
        "identifier",
    } or name.endswith(
        (
            ".id",
            ".serial_no",
            ".part_no",
            ".version",
            ".firmware_ver",
            ".parent",
            ".location",
        )
    ):
        return text
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return flag(text)


@register(
    OS.CISCO_IOSXE,
    r"test platform software database get-n all "
    r"ios_oper/(?P<component>\S+)",
    doc_template="test platform software database get-n all ios_oper/<component>",
)
class TestPlatformSoftwareDatabaseParser(
    BaseParser[
        TestPlatformSoftwareDatabaseResult,
        "TestPlatformSoftwareDatabaseResultWithNulls",
    ]
):
    """Parse IOS operational database records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> TestPlatformSoftwareDatabaseResult:
        """Read IOS operational database records."""
        body = command_body(
            output, r"test platform software database get-n all ios_oper/\S+"
        )
        lines = Lines(body)
        result = TestPlatformSoftwareDatabaseResult(records={})
        while lines.rows:
            header = lines.expect(r"Table Record Index (\d+)\s*=\s*\{")
            record: dict[str, DatabaseField] = {}
            indexes: set[int] = set()
            while not lines.take(r"\}"):
                row = lines.expect(r"\[(\d+)\]\s+([\w.]+)\s*=\s*(.*)")
                index = int(row[1])
                if index in indexes:
                    raise ValueError(f"Repeated database field index: {row[0]}")
                indexes.add(index)
                field = DatabaseField(index=index)
                if not is_placeholder(row[3]):
                    field["value"] = _value(row[2], row[3])
                add(record, row[2], field, row[0])
            add(result["records"], header[1], record, header[0])
        return result
