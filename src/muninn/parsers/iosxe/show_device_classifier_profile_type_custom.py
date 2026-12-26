"""Parse IOS-XE show device classifier profile type custom output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, counter_value
from muninn.parsers.iosxe._security import Lines, has_value, report_rows, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_classifier_profile_type_custom import (
        ShowDeviceClassifierProfileTypeCustomResultWithNulls,
    )


ProfileName = Annotated[str, SchemaDoc("Custom classifier profile name.")]


class CustomProfile(TypedDict):
    """Validity, type, mCon, and ID of a profile."""

    valid: NotRequired[str]
    type: NotRequired[str]
    mcon: NotRequired[int]
    id: NotRequired[str]


class ShowDeviceClassifierProfileTypeCustomResult(TypedDict):
    """Custom classifier profiles by name."""

    profiles: dict[ProfileName, CustomProfile]


@register(OS.CISCO_IOSXE, "show device classifier profile type custom")
class ShowDeviceClassifierProfileTypeCustomParser(
    BaseParser[
        ShowDeviceClassifierProfileTypeCustomResult,
        "ShowDeviceClassifierProfileTypeCustomResultWithNulls",
    ]
):
    """Parse show device classifier profile type custom on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceClassifierProfileTypeCustomResult:
        """Read the CLI output."""
        rows = list(report_rows(output, cls.command))
        lines = Lines("\n".join(rows[:2]))
        header = lines.expect(r"Valid\s+Type\s+Profile Name\s+mCon\s+ID")
        lines.expect("-+")
        columns = header[0].replace("Profile Name", "Profile_Name")
        result = ShowDeviceClassifierProfileTypeCustomResult(profiles={})
        for row in rows[2:]:
            # A full name may contain spaces or extend past its column.
            if full := re.fullmatch(
                rf"({CELL})\s+({CELL})\s+(\S(?:.*?\S)?)\s+({CELL})\s+({CELL})",
                row.rstrip(),
            ):
                valid, kind, name, mcon, identifier = full.groups()
            else:
                valid, kind, name, mcon, identifier = table_fields(row, columns)
            if not has_value(name):
                raise ValueError(f"Missing classifier profile: {row}")
            profile = CustomProfile()
            if has_value(valid):
                profile["valid"] = valid
            if has_value(kind):
                profile["type"] = kind
            if (count := counter_value(mcon, row)) is not None:
                profile["mcon"] = count
            if has_value(identifier):
                profile["id"] = identifier
            add(result["profiles"], name, profile, row)
        if not result["profiles"]:
            raise ValueError("Missing custom profiles")
        return result
