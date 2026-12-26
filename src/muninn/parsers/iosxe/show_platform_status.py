"""Parse IOS-XE 'show platform status' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import named_blocks, read_fields, system_lines
from .show_platform_hardware_authentication_status import ComponentName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_status import (
        ShowPlatformStatusResultWithNulls,
    )


class ComponentAuthEntry(TypedDict):
    """Authentication status and certificate names, when present."""

    status: NotRequired[str]
    issuer: NotRequired[str]
    subject: NotRequired[str]


class ShowPlatformStatusResult(TypedDict):
    """Authentication details keyed by hardware component."""

    components: dict[ComponentName, ComponentAuthEntry]


_LABELS = {"Status": "status", "Issuer": "issuer", "Subject": "subject"}


@register(OS.CISCO_IOSXE, "show platform status")
class ShowPlatformStatusParser(
    BaseParser[ShowPlatformStatusResult, "ShowPlatformStatusResultWithNulls"]
):
    """Parse 'show platform status' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformStatusResult:
        """Read the component blocks without splitting embedded colons."""
        sections = named_blocks(
            system_lines(output, "show platform status"),
            re.compile(r"(.+) Authentication Status:"),
        )
        components: dict[str, ComponentAuthEntry] = {}
        for name, rows in sections.items():
            if not rows or not SEPARATOR_DASH_RE.fullmatch(rows[0]):
                raise ValueError(f"Missing separator for {name}: {rows[:1]}")
            fields = read_fields(
                rows[1:], _LABELS, set(), strict=True, unique_labels=True
            )
            if len(rows) == 1:
                raise ValueError(f"Missing authentication data for {name}")
            components[name] = cast(ComponentAuthEntry, fields)
        return {"components": components}
