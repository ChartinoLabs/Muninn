"""Parse IOS-XE DHCP snooping policy and port overrides."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping import (
        ShowIpDhcpSnoopingResultWithNulls,
    )


class SnoopingPort(TypedDict):
    """One interface policy."""

    trusted: bool
    allow_option: bool
    rate_limit: str


class ShowIpDhcpSnoopingResult(TypedDict):
    """Switch policy and overrides keyed by interface."""

    enabled: bool
    gleaning: NotRequired[bool]
    configured_vlans: NotRequired[list[str]]
    operational_vlans: NotRequired[list[str]]
    proxy_configured_vlans: NotRequired[list[str]]
    proxy_operational_vlans: NotRequired[list[str]]
    option_82: NotRequired[bool]
    circuit_id_format: NotRequired[str]
    allow_untrusted: NotRequired[bool]
    verify_hwaddr: NotRequired[bool]
    verify_giaddr: NotRequired[bool]
    interfaces: NotRequired[dict[InterfaceName, SnoopingPort]]


def _ranges(output: str, feature: str, state: str) -> list[str] | None:
    match = re.search(
        rf"{feature} is {state} on (?:the )?following VLANs:\s*((?:[\d,-]+\s*)+|none)",
        output,
    )
    if not match:
        return None
    if match[1] == "none":
        return []
    return [item for item in "".join(match[1].split()).split(",") if item]


def _policy(line: str, result: ShowIpDhcpSnoopingResult) -> None:
    enabled = line.endswith(" enabled")
    if line.startswith("Switch DHCP gleaning is "):
        result["gleaning"] = enabled
    elif line.startswith("Insertion of option 82 is "):
        result["option_82"] = enabled
    elif line.startswith("circuit-id default format:"):
        result["circuit_id_format"] = line.partition(":")[2].strip()
    elif line.startswith("Option 82 on untrusted port is "):
        result["allow_untrusted"] = line.endswith("is allowed")
    elif line.startswith("Verification of hwaddr field is "):
        result["verify_hwaddr"] = enabled
    elif line.startswith("Verification of giaddr field is "):
        result["verify_giaddr"] = enabled


@register(OS.CISCO_IOSXE, "show ip dhcp snooping")
class ShowIpDhcpSnoopingParser(
    BaseParser[ShowIpDhcpSnoopingResult, "ShowIpDhcpSnoopingResultWithNulls"]
):
    """Read switch policy even when no interface overrides exist."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingResult:
        """Parse the global switch state and trust/rate table."""
        status = re.search(r"Switch DHCP snooping is (enabled|disabled)", output)
        if not status:
            msg = "Missing DHCP snooping status"
            raise ValueError(msg)
        result = ShowIpDhcpSnoopingResult(enabled=status[1] == "enabled")
        if (vlans := _ranges(output, "DHCP snooping", "configured")) is not None:
            result["configured_vlans"] = vlans
        if (vlans := _ranges(output, "DHCP snooping", "operational")) is not None:
            result["operational_vlans"] = vlans
        if (vlans := _ranges(output, "Proxy bridge", "configured")) is not None:
            result["proxy_configured_vlans"] = vlans
        if (vlans := _ranges(output, "Proxy bridge", "operational")) is not None:
            result["proxy_operational_vlans"] = vlans
        for raw in output.splitlines():
            line = raw.strip()
            _policy(line, result)
            if line.split()[:2] == ["Interface", "Trusted"] or line.startswith(
                "DHCP snooping trust/rate is configured on"
            ):
                result.setdefault("interfaces", {})
            if match := re.fullmatch(
                r"(\S+)\s+(yes|no)\s+(yes|no)\s+(\d+|unlimited)", line
            ):
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
                result.setdefault("interfaces", {})[name] = SnoopingPort(
                    trusted=match[2] == "yes",
                    allow_option=match[3] == "yes",
                    rate_limit=match[4],
                )
        return result
