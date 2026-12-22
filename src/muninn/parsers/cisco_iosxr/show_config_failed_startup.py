"""Parser for 'show config failed startup' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_config_failed_startup import (
        ShowConfigFailedStartupResultWithNulls,
    )


class ShowConfigFailedStartupResult(TypedDict):
    """Schema for 'show config failed startup' parsed output."""

    startup_time: str
    failed_lines: NotRequired[list[str]]
    errors: NotRequired[list[str]]


# "!!14:17:51 EDT Fri Sep 04 2026" names the startup the list belongs to.
_STARTUP_RE = re.compile(r"^!!\s*(?P<time>\d{1,2}:\d{2}:\d{2} .+\d{4})$")
_TIMESTAMP_RE = re.compile(r"^\w{3} \w{3}\s+\d+ \d{2}:\d{2}:\d{2}\.\d+ \S+$")


@register(OS.CISCO_IOSXR, "show config failed startup")
class ShowConfigFailedStartupParser(
    BaseParser[ShowConfigFailedStartupResult, "ShowConfigFailedStartupResultWithNulls"]
):
    """Parser for 'show config failed startup' on Cisco IOS-XR.

    Returns when the startup configuration was applied and the lines that
    failed to apply then, in order. ``!!`` comment lines that carry an
    error (``!! % ...``) are returned as ``errors``; other comment lines are
    explanatory text and are skipped. A clean startup has no
    ``failed_lines``.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowConfigFailedStartupResult:
        """Parse 'show config failed startup' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            The startup time and any configuration that failed to apply.

        Raises:
            ValueError: If the output does not name a startup.
        """
        startup_time: str | None = None
        failed: list[str] = []
        errors: list[str] = []
        for raw in output.splitlines():
            line = raw.rstrip()
            stripped = line.strip()
            if not stripped or _TIMESTAMP_RE.match(stripped):
                continue
            if startup_time is None and (match := _STARTUP_RE.match(stripped)):
                startup_time = match["time"]
            elif stripped.startswith("!!"):
                note = stripped.lstrip("!").strip()
                if note.startswith("%"):
                    errors.append(note)
            elif stripped not in ("!", "end"):
                failed.append(line)
        if startup_time is None:
            msg = "No startup time found in output"
            raise ValueError(msg)
        result: ShowConfigFailedStartupResult = {"startup_time": startup_time}
        if failed:
            result["failed_lines"] = failed
        if errors:
            result["errors"] = errors
        return result
