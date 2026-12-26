"""Parse IOS-XE show license usage output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CpuLoad, cpu_load, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_usage import ShowLicenseUsageResultWithNulls


EntitlementTag = Annotated[
    str,
    SchemaDoc(
        "License entitlement tag, or the license name when the heading is only a name "
        "in parentheses."
    ),
]


class License(TypedDict):
    """Usage for an entitlement."""

    license: NotRequired[str]
    description: NotRequired[str]
    count: NotRequired[int]
    version: NotRequired[str]
    status: NotRequired[str]
    export_status: NotRequired[str]
    feature_name: NotRequired[str]
    feature_description: NotRequired[str]
    enforcement_type: NotRequired[str]
    license_type: NotRequired[str]


class ShowLicenseUsageResult(TypedDict):
    """Usage keyed by entitlement tag."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    authorization_status: NotRequired[str]
    license_usage: dict[EntitlementTag, License]


_LABELS: dict[str, str] = {
    name: name.lower().replace(" ", "_")
    for name in (
        "Description",
        "Count",
        "Version",
        "Status",
        "Export status",
        "Feature Name",
        "Feature Description",
        "Enforcement type",
        "License type",
    )
}


def _header(lines: list[str]) -> ShowLicenseUsageResult:
    result = ShowLicenseUsageResult(license_usage={})
    for raw in lines:
        line = raw.strip()
        if line.startswith("Load for "):
            if load := cpu_load(line.removeprefix("Load for ")):
                result["load"] = load
        elif line.startswith("Time source is "):
            result["time_source"] = line.removeprefix("Time source is ")
        elif line.startswith("Status:"):
            status = line.partition(":")[2].strip()
            if status.lower() not in {"", "none", "n/a", "-"}:
                result["authorization_status"] = status
    return result


@register(OS.CISCO_IOSXE, r"show license usage")
class ShowLicenseUsageParser(
    BaseParser[ShowLicenseUsageResult, "ShowLicenseUsageResultWithNulls"]
):
    """Parse license usage data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseUsageResult:
        """Extract the reported values."""
        return parse_usage(output)


def parse_usage(output: str, *, asa: bool = False) -> ShowLicenseUsageResult:
    """Parse entitlement blocks, checking every ASA column."""
    blocks = re.split(
        r"(?m)^[ \t]*(?:([^\s:()][^:\n()]*) )?\(([^()\n]+)\):[ \t]*\r?$", output
    )
    if asa:
        for row in blocks[0].splitlines():
            if row.strip() and row.strip() != "No licenses in use":
                raise ValueError(f"Unexpected license usage: {row}")
    result = _header(blocks[0].splitlines())
    usage = result["license_usage"]
    for i in range(1, len(blocks), 3):
        name, tag, body = blocks[i : i + 3]
        fields = read_fields(
            body.splitlines(), _LABELS, {"count"}, strict=asa, unique_labels=asa
        )
        tag = tag.strip()
        if not tag or tag in usage or not fields:
            raise ValueError(f"Invalid entitlement {tag}")
        if name:
            fields["license"] = name.strip()
        usage[tag] = cast(License, fields)
    if not usage and not any(
        line.strip() == "No licenses in use" for line in blocks[0].splitlines()
    ):
        raise ValueError("Missing license usage")
    return result
