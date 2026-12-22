"""GDOI IPsec selectors and anti-replay settings on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ipsec_sa import GroupIpsecResultWithNulls

TrafficSelector = Annotated[
    str,
    SchemaDoc(
        "Protocol, local address and port, remote address and port, and direction."
    ),
]
GroupName = Annotated[str, SchemaDoc("GDOI group name.")]


class ReplayPolicy(TypedDict):
    """Anti-replay method and window for one traffic selector."""

    replay_method: str
    replay_window: int


class Attachment(TypedDict):
    """A selector includes both ports, addresses, direction and protocol."""

    selectors: dict[TrafficSelector, ReplayPolicy]


class Group(TypedDict):
    """Policy attachments by canonical interface name."""

    interfaces: dict[InterfaceName, Attachment]


class GroupIpsecResult(TypedDict):
    """Policies for all groups on the member."""

    groups: dict[GroupName, Group]


_SELECTOR = re.compile(
    r"protocol\s*=\s*(\S+)\s+local ident\s*=\s*(\S+),\s+port\s*=\s*(\d+)\s+"
    r"remote ident\s*=\s*(\S+),\s+port\s*=\s*(\d+)\s+"
    r"direction:\s*(\S+),\s+replay\(method/window\):\s*(.+?)/(\d+)"
)


def _read_interface(body: str, attachment: Attachment) -> None:
    """Merge identical overlapping SAs but never overwrite a differing policy."""
    for row in _SELECTOR.finditer(body):
        protocol, local, sport, remote, dport, direction, method, window = row.groups()
        selector = f"{protocol} {local}:{sport} {remote}:{dport} {direction}"
        policy = ReplayPolicy(replay_method=method, replay_window=int(window))
        if attachment["selectors"].setdefault(selector, policy) != policy:
            raise ValueError("Conflicting replay settings for GDOI selector")


@register(OS.CISCO_IOSXE, "show crypto gdoi ipsec sa")
class ShowCryptoGdoiIpsecSaParser(
    BaseParser[GroupIpsecResult, "GroupIpsecResultWithNulls"]
):
    """Group installed IPsec policies by group and interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> GroupIpsecResult:
        """Keep selector and policy data independent of changing SAs."""
        groups: dict[str, Group] = {}
        blocks = re.split(r"SA created for group (\S+):", output)
        for name, body in zip(blocks[1::2], blocks[2::2], strict=True):
            parts = re.split(r"(?m)^[ \t]*(\S+\d):[ \t]*$", body)
            for port, section in zip(parts[1::2], parts[2::2], strict=True):
                if not _SELECTOR.search(section):
                    continue
                interfaces = groups.setdefault(name, {"interfaces": {}})["interfaces"]
                link = canonical_interface_name(port, os=OS.CISCO_IOSXE)
                _read_interface(section, interfaces.setdefault(link, {"selectors": {}}))
        if not groups:
            raise ValueError("Missing GDOI IPsec selectors")
        return {"groups": groups}
