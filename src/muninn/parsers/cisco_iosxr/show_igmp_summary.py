"""Parse IOS-XR `show igmp summary`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._multicast import XR_INTERFACE, interface, labels, present

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_igmp_summary import ResultWithNulls


class Groups(TypedDict, total=False):
    """Interface group limits."""

    groups: int
    max_groups: int


class Result(TypedDict):
    """IGMP resource usage."""

    interfaces: NotRequired[dict[InterfaceName, Groups]]
    robustness: NotRequired[int]
    group_interfaces: NotRequired[int]
    max_groups: NotRequired[int]
    supported_interfaces: NotRequired[int]
    unsupported_interfaces: NotRequired[int]
    enabled_interfaces: NotRequired[int]
    disabled_interfaces: NotRequired[int]
    mte_tuple_count: NotRequired[int]


def _counts(lines: list[str]) -> Result:
    values = labels(lines)
    result: Result = {}
    if "Supported Interfaces" in values:
        result["supported_interfaces"] = int(values["Supported Interfaces"])
    if "Unsupported Interfaces" in values:
        result["unsupported_interfaces"] = int(values["Unsupported Interfaces"])
    if "Enabled Interfaces" in values:
        result["enabled_interfaces"] = int(values["Enabled Interfaces"])
    if "Disabled Interfaces" in values:
        result["disabled_interfaces"] = int(values["Disabled Interfaces"])
    if "MTE tuple count" in values:
        result["mte_tuple_count"] = int(values["MTE tuple count"])
    _limits(result, lines)
    return result


def _limits(result: Result, lines: list[str]) -> None:
    for line in lines:
        label, _, value = line.rpartition(" ")
        label = label.rstrip()
        if not present(value):
            continue
        if label == "Robustness Value":
            result["robustness"] = int(value)
        elif label == "No. of Group x Interfaces":
            result["group_interfaces"] = int(value)
        elif label == "Maximum number of Groups for this VRF":
            result["max_groups"] = int(value)


@register(
    OS.CISCO_IOSXR,
    r"show igmp(?: vrf (?P<vrf_name>\S+))? summary",
    doc_template="show igmp [vrf <vrf-name>] summary",
)
class ShowIgmpSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show igmp summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract igmp summary data."""
        lines = [line.strip() for line in output.splitlines()]
        result = _counts(lines)
        interfaces: dict[str, Groups] | None = None
        for line in lines:
            fields = line.split()
            if fields == ["Interface", "Number", "Max", "#"]:
                interfaces = result.setdefault("interfaces", {})
            elif (
                interfaces is not None
                and fields
                and re.fullmatch(XR_INTERFACE, fields[0])
            ):
                name, count, limit = fields
                key = interface(name)
                if key in interfaces:
                    raise ValueError(line)
                groups: Groups = {}
                if present(count):
                    groups["groups"] = int(count)
                if present(limit):
                    groups["max_groups"] = int(limit)
                if not groups:
                    raise ValueError(line)
                interfaces[key] = groups
        if not result:
            raise ValueError("Missing IGMP summary")
        return result
