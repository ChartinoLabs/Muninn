"""Parse IOS-XE show lisp multihoming site-id instance-id output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_multihoming import (
    PRIORITY_WEIGHT,
    SITE,
    SITE_LABELS,
    TOP,
    Preference,
    SiteSettings,
    TopId,
    address,
    fields,
    normalize_interface,
    preference,
)
from ._lisp_reports import present
from ._lisp_tables import InstanceId, Locator, SiteId, table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_multihoming_site_id_instance_id import (
        ShowLispMultihomingSiteIdInstanceIdResultWithNulls,
    )


class InstancePeer(Preference, total=False):
    """Reachability and spanning tree root advertised by a peer."""

    reachability: str
    root_id: str
    root_site: int
    root_cost: int


class Instance(SiteSettings, total=False):
    """VLAN, designated forwarder status, and root information."""

    vlan: int
    mst_instance: int
    df_status: str
    root_id: str
    root_port_site: int
    root_path_cost: int
    peers: dict[Locator, InstancePeer]


class ShowLispMultihomingSiteIdInstanceIdResult(TypedDict):
    """Instances by LISP top ID, site ID, and instance ID."""

    lisp_instances: dict[TopId, dict[SiteId, dict[InstanceId, Instance]]]


def _peers(lines: Lines) -> dict[str, InstancePeer]:
    header = lines.expect(
        r"Locator\s+Pri/Wgt\s+Reachability\s+Root-ID\s+Root-Site\s+Root-Cost"
    )
    result: dict[str, InstancePeer] = {}
    pattern = (
        rf"({IP_ADDRESS})\s+{PRIORITY_WEIGHT}\s+({CELL})\s+({CELL})"
        rf"\s+({NUMBER})\s+({NUMBER})"
    )
    for row in table_rows(lines, header[0], pattern):
        peer = InstancePeer()
        preference(peer, row[2], row[3])
        if present(row[4]):
            peer["reachability"] = row[4]
        if present(row[5]):
            peer["root_id"] = row[5]
        if row[6].isdecimal():
            peer["root_site"] = int(row[6])
        if row[7].isdecimal():
            peer["root_cost"] = int(row[7])
        add(result, address(row[1], row[0]), peer, row[0])
    if not result:
        raise ValueError(f"Missing instance peer: {lines.next_line}")
    return result


def _instance(lines: Lines) -> Instance:
    entry = Instance()
    fields(
        lines,
        entry,
        {
            **SITE_LABELS,
            "VLAN": "vlan",
            "MST Instance": "mst_instance",
            "DF Status": "df_status",
            "Root ID": "root_id",
            "Root Port Site": "root_port_site",
            "Root Path Cost": "root_path_cost",
        },
        ("vlan", "mst_instance", "root_port_site", "root_path_cost", "l2_host_count"),
    )
    normalize_interface(entry)
    if lines.take("Multihoming Peers:"):
        entry["peers"] = _peers(lines)
    if not entry:
        raise ValueError(f"Missing instance information: {lines.next_line}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+) instance-id \*",
    doc_template="show lisp multihoming site-id <site-id> instance-id *",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+) instance-id (?P<instance_id>\d+)",
    doc_template="show lisp multihoming site-id <site-id> instance-id <instance-id>",
)
class ShowLispMultihomingSiteIdInstanceIdParser(
    BaseParser[
        ShowLispMultihomingSiteIdInstanceIdResult,
        "ShowLispMultihomingSiteIdInstanceIdResultWithNulls",
    ]
):
    """Parse show lisp multihoming site-id instance-id."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMultihomingSiteIdInstanceIdResult:
        """Accumulate instances across repeated top and site headings."""
        lines = Lines(
            output, r"show lisp multihoming site-id \d+ instance-id (?:\d+|\*)"
        )
        result = ShowLispMultihomingSiteIdInstanceIdResult(lisp_instances={})
        while lines.next_line:
            top = lines.expect(TOP)
            site = lines.expect(SITE)
            iid = lines.expect(r"Instance-ID:\s+(\d+)")
            sites = result["lisp_instances"].setdefault(top[1], {})
            add(sites.setdefault(site[1], {}), iid[1], _instance(lines), iid[0])
        return result
