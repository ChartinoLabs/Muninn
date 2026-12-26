"""Parse 'show ntp config' on IOS-XE."""

import re
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ntp_associations import PeerAddress
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._timing import add, interface, lines, present
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ntp_config import ShowNtpConfigResultWithNulls


class NtpServer(TypedDict):
    """Server address and explicitly configured options."""

    address: str
    source: NotRequired[str]
    key: NotRequired[int]
    prefer: NotRequired[bool]


class ShowNtpConfigResult(TypedDict):
    """NTP servers grouped by VRF when one is specified."""

    servers: NotRequired[dict[PeerAddress, NtpServer]]
    vrfs: NotRequired[dict[VrfName, dict[PeerAddress, NtpServer]]]


_SERVER = re.compile(
    rf"ntp server\s+(?:vrf\s+(\S+)\s+)?({IPV4_ADDRESS})"
    r"(?:\s+source\s+(\S+))?"
    rf"(?:\s+key\s+({NUMBER}))?(?:\s+(prefer))?"
)
_WRAPPED_VRF = re.compile(
    rf"(?m)^([ \t]*ntp server vrf \S+)[ \t]*\r?\n[ \t]*(?={IPV4_ADDRESS})"
)


@register(OS.CISCO_IOS, "show ntp config")
@register(OS.CISCO_IOSXE, "show ntp config")
class ShowNtpConfigParser(
    BaseParser[ShowNtpConfigResult, "ShowNtpConfigResultWithNulls"]
):
    """Parse NTP server configuration lines."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpConfigResult:
        """Preserve the scope, key, and preference of each server."""
        result = ShowNtpConfigResult()
        for line in lines(_WRAPPED_VRF.sub(r"\1 ", output), "show ntp config"):
            if not (match := _SERVER.fullmatch(line)):
                raise ValueError(f"Invalid NTP server: {line}")
            vrf, address, source, key, prefer = match.groups()
            if vrf and not present(vrf):
                raise ValueError(f"Missing NTP server VRF: {line}")
            try:
                IPv4Address(address)
            except ValueError as exc:
                raise ValueError(f"Invalid NTP server address: {line}") from exc
            entry = NtpServer(address=address)
            if source and present(source):
                entry["source"] = interface(source)
            if key and present(key):
                entry["key"] = int(key)
            if prefer:
                entry["prefer"] = True
            if vrf:
                servers = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                servers = result.setdefault("servers", {})
            add(servers, address, entry, line)
        if not result:
            raise ValueError("No NTP servers found")
        return result
