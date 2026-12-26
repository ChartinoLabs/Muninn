"""Parse IOS-XE show ip admission cache output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import NUMBER, ClientMac, Lines, has_value
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_admission_cache import (
        ShowIpAdmissionCacheResultWithNulls,
    )


class AdmissionClient(TypedDict):
    """Address and authentication status of one client."""

    client_ip: NotRequired[str]
    ipv6: NotRequired[str]
    state: NotRequired[str]
    method: NotRequired[str]


class ShowIpAdmissionCacheResult(TypedDict):
    """Session totals and authentication proxy clients."""

    total_sessions: NotRequired[int]
    init_sessions: NotRequired[int]
    clients: NotRequired[dict[ClientMac, AdmissionClient]]
    vrfs: NotRequired[dict[VrfName, dict[ClientMac, AdmissionClient]]]


_CLIENT = (
    rf"Client Mac ({MAC_ADDRESS}) Client IP(?:\s+({CELL}))?\s+IPv6\s*([^,]*), "
    rf"State ([^,]+)(?:, Method\b\s*([^,]*))?(?:, VRF\s+({CELL}))?"
)


def _client(row: re.Match[str]) -> AdmissionClient:
    entry = AdmissionClient()
    if row[2] and has_value(row[2]):
        entry["client_ip"] = row[2]
    if has_value(row[3]):
        entry["ipv6"] = row[3]
    if has_value(row[4]):
        entry["state"] = row[4]
    if row[5] and has_value(row[5]):
        entry["method"] = row[5]
    return entry


@register(OS.CISCO_IOSXE, "show ip admission cache")
class ShowIpAdmissionCacheParser(
    BaseParser[ShowIpAdmissionCacheResult, "ShowIpAdmissionCacheResultWithNulls"]
):
    """Parse show ip admission cache on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpAdmissionCacheResult:
        """Read the CLI output."""
        lines = Lines(output, "show ip admission cache")
        lines.expect("Authentication Proxy Cache")
        if lines.take("Legend:"):
            lines.expect(r"\^ - Sleeping Client")
        totals = lines.expect(rf"Total Sessions: {NUMBER} Init Sessions: {NUMBER}")
        result = ShowIpAdmissionCacheResult()
        if totals[1]:
            result["total_sessions"] = int(totals[1])
        if totals[2]:
            result["init_sessions"] = int(totals[2])
        while lines.next_line:
            row = lines.expect(_CLIENT)
            if row[6] and has_value(row[6]):
                clients = result.setdefault("vrfs", {}).setdefault(row[6], {})
            else:
                clients = result.setdefault("clients", {})
            add(clients, row[1], _client(row), row[0])
        if "clients" not in result and "vrfs" not in result:
            if result.get("total_sessions") != 0:
                raise ValueError("Missing admission clients")
            result["clients"] = {}
        return result
