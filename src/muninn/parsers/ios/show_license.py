"""Parser for 'show license' command on IOS and IOS-XE."""

import re
from typing import Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

# Pattern to match the start of each license entry
_INDEX_FEATURE = re.compile(r"^Index\s+(\d+)\s+Feature:\s+(\S+)")

# Pattern to match key-value attribute lines
_ATTRIBUTE = re.compile(r"^\s+(\S[\w ]*\S)\s*:\s+(.+)$")


class LicenseEntry(TypedDict):
    """Schema for a single license feature entry."""

    index: int
    feature: str
    license_type: NotRequired[str]
    license_state: NotRequired[str]
    license_count: NotRequired[str]
    license_priority: NotRequired[str]
    period_left: NotRequired[str]
    period_used: NotRequired[str]


class ShowLicenseResult(TypedDict):
    """Schema for 'show license' parsed output."""

    licenses: dict[str, LicenseEntry]


# Maps raw attribute names to schema field names
_ATTR_MAP: dict[str, str] = {
    "License Type": "license_type",
    "License State": "license_state",
    "License Count": "license_count",
    "License Priority": "license_priority",
    "Period left": "period_left",
    "Period Used": "period_used",
}


def _parse_licenses(output: str) -> ShowLicenseResult:
    licenses: dict[str, LicenseEntry] = {}
    current_entry: LicenseEntry | None = None

    for line in output.splitlines():
        index_match = _INDEX_FEATURE.match(line)
        if index_match:
            index = int(index_match.group(1))
            feature = index_match.group(2)
            current_entry = LicenseEntry(
                index=index,
                feature=feature,
            )
            licenses[feature] = current_entry
            continue

        if current_entry is None:
            continue

        attr_match = _ATTRIBUTE.match(line)
        if attr_match:
            raw_key = attr_match.group(1)
            raw_value = attr_match.group(2).strip()
            field_name = _ATTR_MAP.get(raw_key)
            if field_name is not None:
                _d = cast(dict[str, Any], current_entry)
                _d[field_name] = raw_value

    if not licenses:
        msg = "No license entries found in output"
        raise ValueError(msg)

    return ShowLicenseResult(licenses=licenses)


@register(OS.CISCO_IOS, "show license")
class ShowLicenseParser(BaseParser[ShowLicenseResult]):
    """Parser for 'show license' command.

    Example output:
        Index 1 Feature: appxk9
                Period left: Life time
                License Type: Permanent
                License State: Active, In Use
                License Count: Non-Counted
                License Priority: Medium
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseResult:
        """Parse 'show license' output.

        Args:
            output: Raw CLI output from 'show license' command.

        Returns:
            Parsed data keyed by feature name.

        Raises:
            ValueError: If no license entries are found in the output.
        """
        return _parse_licenses(output)


@register(OS.CISCO_IOSXE, "show license")
class ShowLicenseXEParser(BaseParser[ShowLicenseResult]):
    """Omit unset priorities while preserving the legacy IOS contract."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseResult:
        """Parse features without placeholder priorities."""
        result = _parse_licenses(output)
        for entry in result["licenses"].values():
            if entry.get("license_priority") == "None":
                del entry["license_priority"]
        return result
