"""Parse IOS-XE show device-tracking policy output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, policy_name, targets
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_policy import (
        ShowDeviceTrackingPolicyResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Protocol used for gleaning.")]


class Gleaning(TypedDict):
    """Gleaning state and optional protection."""

    enabled: bool
    protecting_prefix_list: NotRequired[str]


class ShowDeviceTrackingPolicyResult(TypedDict):
    """Device tracking configuration and applications."""

    policy_name: str
    targets: NotRequired[Targets]
    trusted_port: NotRequired[bool]
    security_level: NotRequired[str]
    device_role: NotRequired[str]
    data_glean: NotRequired[str]
    destination_glean: NotRequired[str]
    prefix_glean: NotRequired[str]
    gleaning: NotRequired[dict[Protocol, Gleaning]]
    address_count_per_mac: NotRequired[dict[AddressFamily, int]]
    cache_poisoning_guard: NotRequired[dict[AddressFamily, str]]
    origin: NotRequired[str]
    tracking: NotRequired[str]


def _gleaning(lines: Lines, result: ShowDeviceTrackingPolicyResult) -> None:
    while row := lines.take(
        r"(NOT )?gleaning from (.+?)(?: protecting prefix-list (\S+))?"
    ):
        protocols = result.setdefault("gleaning", {})
        if row[2] in protocols:
            raise ValueError(f"Duplicate gleaning protocol: {row[0]}")
        entry = Gleaning(enabled=not row[1])
        if row[3] and present(row[3]):
            entry["protecting_prefix_list"] = row[3]
        protocols[row[2]] = entry


def _address_settings(lines: Lines, result: ShowDeviceTrackingPolicyResult) -> None:
    seen: set[str] = set()
    while row := lines.take(rf"limit address-count for (\S+) per mac ({NUMBER})"):
        if row[1] in seen:
            raise ValueError(f"Duplicate address limit: {row[0]}")
        seen.add(row[1])
        if row[2].isdecimal():
            result.setdefault("address_count_per_mac", {})[row[1]] = int(row[2])
    seen.clear()
    while row := lines.take(r"cache poisoning guard (\S+) (\S+)"):
        if row[2] in seen:
            raise ValueError(f"Duplicate guard: {row[0]}")
        seen.add(row[2])
        if present(row[1]):
            result.setdefault("cache_poisoning_guard", {})[row[2]] = row[1]


_COMMAND = r"show device-tracking policy (?P<policy_name>\S+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show device-tracking policy <policy-name>",
)
class ShowDeviceTrackingPolicyParser(
    BaseParser[
        ShowDeviceTrackingPolicyResult, "ShowDeviceTrackingPolicyResultWithNulls"
    ]
):
    """Parse show device-tracking policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingPolicyResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        name = policy_name(lines, "Device-tracking")
        result = ShowDeviceTrackingPolicyResult(policy_name=name)
        if lines.take("trusted-port"):
            result["trusted_port"] = True
        if level := lines.value(r"security-level (.+)"):
            result["security_level"] = level
        if role := lines.value(r"device-role (.+)"):
            result["device_role"] = role
        if mode := lines.value(r"data-glean (.+)"):
            result["data_glean"] = mode
        if mode := lines.value(r"destination-glean (.+)"):
            result["destination_glean"] = mode
        if mode := lines.value(r"prefix-glean (.+)"):
            result["prefix_glean"] = mode
        _gleaning(lines, result)
        _address_settings(lines, result)
        if origin := lines.value(r"origin (.+)"):
            result["origin"] = origin
        if tracking := lines.value(r"tracking (.+)"):
            result["tracking"] = tracking
        if lines.next_line:
            result["targets"] = targets(lines, name)
        return result
