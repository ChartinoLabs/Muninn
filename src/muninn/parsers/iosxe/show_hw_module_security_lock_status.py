"""Parse IOS-XE show hw-module <filesystem> security-lock status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_security_lock_status import (
        ShowHwModuleSecurityLockStatusResultWithNulls,
    )


class ShowHwModuleSecurityLockStatusResult(TypedDict):
    """Drive capabilities, lock status, partitioning, and TAM object status."""

    drive_supported: NotRequired[str]
    locking_enabled: NotRequired[str]
    locked: NotRequired[str]
    partitioned: NotRequired[str]
    tam_object: NotRequired[str]


_FIELDS = {
    "Drive Supported": "drive_supported",
    "Locking Enabled": "locking_enabled",
    "Locked": "locked",
    "Partitioned": "partitioned",
    "TAM Object": "tam_object",
}


@register(
    OS.CISCO_IOSXE,
    r"show hw-module (?P<filesystem>[^\s|]+) security-lock status",
    doc_template="show hw-module <filesystem> security-lock status",
)
class ShowHwModuleSecurityLockStatusParser(
    BaseParser[
        ShowHwModuleSecurityLockStatusResult,
        "ShowHwModuleSecurityLockStatusResultWithNulls",
    ]
):
    """Parse show hw-module <filesystem> security-lock status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleSecurityLockStatusResult:
        """Read show hw-module <filesystem> security-lock status output."""
        values: dict[str, str] = {}
        seen = set()
        for part in command_body(
            output, r"show hw-module \S+ security-lock status"
        ).split(","):
            label, separator, value = part.strip().partition(":")
            if not separator or label not in _FIELDS or label in seen or "\n" in value:
                raise ValueError(f"Invalid security-lock field: {part}")
            seen.add(label)
            if has_value(value.strip()):
                values[_FIELDS[label]] = value.strip()
        if not values:
            raise ValueError("No drive status reported")
        return cast(ShowHwModuleSecurityLockStatusResult, values)
