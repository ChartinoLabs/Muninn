"""Parse IOS-XE show mdns-sd service-policy association vlan output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._multicast import CELL, table_rows, unset
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_service_policy_association_vlan import (
        ShowMdnsSdServicePolicyAssociationVlanResultWithNulls,
    )


class VlanPolicy(TypedDict):
    """Service policy associated with a VLAN."""

    service_policy: NotRequired[str]


class ShowMdnsSdServicePolicyAssociationVlanResult(TypedDict):
    """Service policies by VLAN ID."""

    vlans: dict[VlanId, VlanPolicy]


@register(OS.CISCO_IOSXE, "show mdns-sd service-policy association vlan")
class ShowMdnsSdServicePolicyAssociationVlanParser(
    BaseParser[
        ShowMdnsSdServicePolicyAssociationVlanResult,
        "ShowMdnsSdServicePolicyAssociationVlanResultWithNulls",
    ]
):
    """Parse show mdns-sd service-policy association vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdServicePolicyAssociationVlanResult:
        """Read one association per VLAN."""
        lines = [
            line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        if not lines or not re.fullmatch(r"=+ VLAN policy association =+", lines[0]):
            raise ValueError(f"Expected VLAN policy association: {lines[:1]}")
        vlans: dict[str, VlanPolicy] = {}
        for line in table_rows(lines[1:], "VLAN Service-policy"):
            row = re.fullmatch(rf"(\d+)(?:\s+({CELL}))?", line)
            if not row:
                raise ValueError(f"Invalid VLAN policy association: {line}")
            policy = VlanPolicy()
            if row[2] and not unset(row[2]):
                policy["service_policy"] = row[2]
            add(vlans, row[1], policy, line)
        return {"vlans": vlans}
