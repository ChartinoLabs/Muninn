"""Parser for 'show fips status' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import is_unset
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fips_status import ShowFipsStatusResultWithNulls


class ShowFipsStatusResult(TypedDict):
    """FIPS state and readiness for the reported scope."""

    scope: str
    fips_state: NotRequired[str]
    sesa_ready: NotRequired[bool]
    running_in_fips_mode: NotRequired[bool]


@register(OS.CISCO_IOSXE, "show fips status")
class ShowFipsStatusParser(
    BaseParser[ShowFipsStatusResult, "ShowFipsStatusResultWithNulls"]
):
    """Parse 'show fips status' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFipsStatusResult:
        """Read either a named state with SESA readiness or a mode statement."""
        line = command_body(output, cls.command).strip()
        scope = r"(Switch(?: and Stacking)?) (?:is|are) "
        if match := re.fullmatch(
            scope + r"in Fips (.+) state and (not )?SESA Ready", line
        ):
            result = ShowFipsStatusResult(scope=match[1], sesa_ready=not match[3])
            if not is_unset(match[2]):
                result["fips_state"] = match[2]
            return result
        if match := re.fullmatch(scope + r"(not )?running in fips mode", line):
            return {"scope": match[1], "running_in_fips_mode": not match[2]}
        raise ValueError(f"Unexpected FIPS status: {line}")
