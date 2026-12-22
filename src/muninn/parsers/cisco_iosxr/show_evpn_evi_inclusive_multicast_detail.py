"""Parse IOS-XR 'show evpn evi inclusive-multicast detail'."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

from .show_evpn_evi_inclusive_multicast import (
    EthernetTag,
    Origin,
    OriginatingIp,
    add_origin,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_evi_inclusive_multicast_detail import (
        ShowEvpnEviInclusiveMulticastDetailResultWithNulls,
    )


class Detail(Origin):
    """Multicast tunnel attributes."""

    tep_id: NotRequired[str]
    pmsi_type: NotRequired[int]
    nexthop: NotRequired[str]
    sr_te_info: NotRequired[str]
    sid: NotRequired[str]
    source: NotRequired[str]
    e_tree: NotRequired[str]


Origins = dict[Evi, dict[EthernetTag, dict[OriginatingIp, Detail]]]


def _attribute(entry: Detail, key: str, value: str) -> None:
    if value.lower() in {"", "n/a", "-", "none"}:
        return
    match key:
        case "TEPid":
            entry["tep_id"] = value
        case "PMSI Type":
            entry["pmsi_type"] = int(value)
        case "Nexthop":
            entry["nexthop"] = value
        case "SR-TE Info":
            entry["sr_te_info"] = value
        case "SID":
            entry["sid"] = value
        case "Source":
            entry["source"] = value
        case "E-Tree":
            entry["e_tree"] = value


@register(
    OS.CISCO_IOSXR, r"show evpn evi vpn-id (?P<vpn_id>\d+) inclusive-multicast detail"
)
@register(OS.CISCO_IOSXR, "show evpn evi inclusive-multicast detail")
class ShowEvpnEviInclusiveMulticastDetailParser(
    BaseParser[Origins, "ShowEvpnEviInclusiveMulticastDetailResultWithNulls"]
):
    """Parse evpn evi inclusive-multicast detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Origins:
        """Extract evpn evi inclusive-multicast detail data."""
        rows: Origins = {}
        entry: Detail | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"^\d+\s", line):
                entry = Detail()
                add_origin(rows, line, entry)
            elif entry is not None:
                key, _, value = line.partition(":")
                _attribute(entry, key.strip(), value.strip())
        if not rows and "Originating IP" not in output:
            raise ValueError("Missing multicast table")
        return rows
