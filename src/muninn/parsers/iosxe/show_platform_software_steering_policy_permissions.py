"""Parse IOS-XE IPv4 steering policy permissions."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._sdwan import read_heading
from ._security import Lines
from .show_group_policy_traffic_steering_permissions import DestinationSgt, SourceSgt

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_steering_policy_permissions import (
        ShowPlatformSoftwareSteeringPolicyPermissionsResultWithNulls,
    )


class ShowPlatformSoftwareSteeringPolicyPermissionsResult(TypedDict):
    """Policy IDs by source and destination security group tag."""

    groups: dict[SourceSgt, dict[DestinationSgt, list[str]]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager switch "
    r"(?P<switch>[^\s|]+) R0 permissions ipv4 (?P<sgt>\d+) (?P<dgt>\d+)",
    doc_template="show platform software steering-policy forwarding-manager switch "
    "<switch> R0 permissions ipv4 <sgt> <dgt>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager R0 "
    r"permissions ipv4 (?P<sgt>\d+) (?P<dgt>\d+)",
    doc_template="show platform software steering-policy forwarding-manager R0 "
    "permissions ipv4 <sgt> <dgt>",
)
class ShowPlatformSoftwareSteeringPolicyPermissionsParser(
    BaseParser[
        ShowPlatformSoftwareSteeringPolicyPermissionsResult,
        "ShowPlatformSoftwareSteeringPolicyPermissionsResultWithNulls",
    ]
):
    """Parse IPv4 steering policy permissions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSteeringPolicyPermissionsResult:
        """Read IPv4 steering policy permissions."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Forwarding Manager steering-policy cell Information")
        read_heading(lines.rows, "sgt dgt Policy ID")
        result = ShowPlatformSoftwareSteeringPolicyPermissionsResult(groups={})
        while lines.rows:
            row = lines.expect(r"(\d+)\s+(\d+)\s+(\d+)")
            policies = result["groups"].setdefault(row[1], {}).setdefault(row[2], [])
            if row[3] in policies:
                raise ValueError(f"Duplicate permission: {row[0]}")
            policies.append(row[3])
        return result
