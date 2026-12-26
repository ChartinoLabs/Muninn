"""Parse IOS-XE 'show smartpower version' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.parsers.iosxe._gdoi import fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_smartpower_version import (
        ShowSmartpowerVersionResultWithNulls,
    )


class ShowSmartpowerVersionResult(TypedDict):
    """SmartPower status and software versions."""

    status: NotRequired[str]
    ios_version: NotRequired[str]
    smartpower_specification: NotRequired[str]
    smartpower_version: NotRequired[str]
    powernet_sdk_version: NotRequired[str]


_LABELS = {
    "IOS Version": "ios_version",
    "SmartPower Specification": "smartpower_specification",
    "SmartPower Version": "smartpower_version",
    "Powernet SDK Version": "powernet_sdk_version",
}


@register(OS.CISCO_IOSXE, "show smartpower version")
class ShowSmartpowerVersionParser(
    BaseParser[ShowSmartpowerVersionResult, "ShowSmartpowerVersionResultWithNulls"]
):
    """Parse SmartPower status and software versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSmartpowerVersionResult:
        """Preserve the complete IOS version including the build identifier."""
        lines = output_lines(output, "smartpower version")
        heading = lines[0].strip() if lines else ""
        match = re.fullmatch(r"SmartPower is (.+)", heading)
        if not match:
            raise ValueError(f"Invalid SmartPower status: {heading}")
        report = Lines("\n".join(lines[1:]))
        values = fields(report, _LABELS)
        report.finish()
        if not is_unset(match[1]):
            values["status"] = match[1]
        return cast(ShowSmartpowerVersionResult, values)
