"""Parse IOS-XE FED MATM adjacency resource details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_l2 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    AdjacencyId,
    adjacency_cells,
    entry,
)
from ._fed_punt import Asic, report, values
from ._fields import CELL, add, counter_value, labeled_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_matm_adjacencies_adjkey import (
        ShowPlatformSoftwareFedMatmAdjacenciesAdjkeyResultWithNulls,
    )


FeatureId = Annotated[str, SchemaDoc("ID of a feature sharing the resource.")]


class Resource(TypedDict, total=False):
    """Rewrite and encapsulation data for one ASIC instance."""

    asic: str
    ri: str
    rewrite_type: str
    mapped_rii: str
    src_ip: str
    dst_ip: str
    ivxlan_dst_mac: str
    ivxlan_src_mac: str
    ipv4_ttl: int
    iid_present: int
    lisp_iid: str
    lisp_flags: str
    dst_port: int
    update_only_l3if: int
    is_sgt: int
    is_ttl_prop: int
    l3if_le: str
    port_le: str
    vlan_le: str


class RiDetails(TypedDict, total=False):
    """Rewrite resource ownership, indices, cookie, and ASIC instances."""

    handle: str
    res_type: str
    res_switch_num: str
    asic_num: str
    feature_id: str
    lkp_ftr_id: str
    ref_count: int
    priv_ri_priv_si_handle: str
    index0: str
    mtu_index_l3u_ri_index0: str
    index1: str
    mtu_index_l3u_ri_index1: str
    features_sharing_resource: dict[FeatureId, int]
    cookie_length: int
    cookie: str
    asic_instances: dict[Asic, Resource]


class Adjacency(TypedDict, total=False):
    """Adjacency attributes and timestamps."""

    if_number: str
    vni: str
    length: int
    vlan: int
    encap: str
    link: str
    source_ip: str
    dest_ip: str
    si_handle: str
    ri_handle: str
    l3mri_handle: str
    di_handle: str
    obj_type: str
    created_time: str
    last_modified_time: str
    current_time: str
    ri_details: RiDetails


class ShowPlatformSoftwareFedMatmAdjacenciesAdjkeyResult(TypedDict):
    """MATM adjacency details by adjacency ID."""

    adjacencies: dict[AdjacencyId, Adjacency]


_HEADER = (
    "ADJ_ID IF_NUMBER VNI Len Vlan Encap Link Source IP Dest IP siHandle "
    "riHandle l3mriHandle diHandle Obj_type"
)
_COLUMNS = (
    "if_number vni length vlan encap link source_ip dest_ip si_handle "
    "ri_handle l3mri_handle di_handle obj_type"
)
_TIMES = {
    "Created Time": "created_time",
    "Last Modified Time": "last_modified_time",
    "Current Time": "current_time",
}
_RESOURCE = {
    "Src IP": "src_ip",
    "Dst IP": "dst_ip",
    "iVxlan dstMac": "ivxlan_dst_mac",
    "iVxlan srcMac": "ivxlan_src_mac",
    "IPv4 TTL": "ipv4_ttl",
    "iid present": "iid_present",
    "lisp iid": "lisp_iid",
    "lisp flags": "lisp_flags",
    "dst Port": "dst_port",
    "update only l3if": "update_only_l3if",
    "is Sgt": "is_sgt",
    "is TTL Prop": "is_ttl_prop",
    "L3if LE": "l3if_le",
    "Port LE": "port_le",
    "Vlan LE": "vlan_le",
}
_NUMBERS = {
    "ipv4_ttl",
    "iid_present",
    "dst_port",
    "update_only_l3if",
    "is_sgt",
    "is_ttl_prop",
}
_INSTANCE = r"Detailed Resource Information \(ASIC_INSTANCE# (\d+)\)"


def _instances(lines: Lines) -> dict[str, Resource]:
    instances: dict[str, Resource] = {}
    while title := lines.take(_INSTANCE):
        header = lines.expect(
            rf"ASIC#:(?P<asic>{CELL}) RI:(?P<ri>{CELL}) "
            rf"Rewrite_type:(?P<rewrite_type>{CELL}) Mapped_rii:(?P<mapped_rii>{CELL})"
        )
        body = []
        while lines.rows and lines.next_line.partition(":")[0].strip() in _RESOURCE:
            body.append(lines.rows.popleft())
        fields = labeled_fields(body, _RESOURCE, _NUMBERS)
        resource = cast(Resource, {**values(header), **fields})
        add(instances, title[1], resource, title[0])
    return instances


def _features(line: str) -> dict[str, int]:
    features: dict[str, int] = {}
    for item in line.rstrip(",").split(","):
        match = re.fullmatch(r"\s*(\d+)\s+\((\d+)\)", item)
        if not match:
            raise ValueError(f"Invalid features sharing resource: {line}")
        add(features, match[1], int(match[2]), line)
    return features


def _ri(lines: Lines) -> RiDetails:
    owner = lines.expect(
        rf"Handle:(?P<handle>{CELL}) Res-Type:(?P<res_type>{CELL}) "
        rf"Res-Switch-Num:(?P<res_switch_num>{CELL}) Asic-Num:(?P<asic_num>{CELL}) "
        rf"Feature-ID:(?P<feature_id>{CELL}) Lkp-ftr-id:(?P<lkp_ftr_id>{CELL}) "
        rf"ref_count:(?P<ref_count>{CELL})"
    )
    indices = lines.expect(
        rf"priv_ri/priv_si Handle:(?P<priv_ri_priv_si_handle>{CELL}) "
        rf"Hardware Indices/Handles: index0:(?P<index0>{CELL})\s+"
        rf"mtu_index/l3u_ri_index0:(?P<mtu_index_l3u_ri_index0>{CELL})\s+"
        rf"index1:(?P<index1>{CELL})\s+"
        rf"mtu_index/l3u_ri_index1:(?P<mtu_index_l3u_ri_index1>{CELL})"
    )
    details = cast(RiDetails, {**values(owner, "ref_count"), **values(indices)})
    if features := lines.value(r"Features sharing this resource:\s*(.+)"):
        details["features_sharing_resource"] = _features(features)
    if cookie := lines.take(r"Cookie length:\s*(.*)"):
        if (length := counter_value(cookie[1], cookie[0])) is not None:
            details["cookie_length"] = length
        if data := lines.take(r"[\da-fA-F]{2}(?:\s+[\da-fA-F]{2})*"):
            details["cookie"] = data[0]
    if instances := _instances(lines):
        details["asic_instances"] = instances
    return details


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"matm adjacencies adjkey (?P<adj_key>[^\s|]+)",
    doc_template=SWITCH_DOC + "matm adjacencies adjkey <adj-key>",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"matm adjacencies adjkey (?P<adj_key>[^\s|]+)",
    doc_template=MODE_DOC + "matm adjacencies adjkey <adj-key>",
)
class ShowPlatformSoftwareFedMatmAdjacenciesAdjkeyParser(
    BaseParser[
        ShowPlatformSoftwareFedMatmAdjacenciesAdjkeyResult,
        "ShowPlatformSoftwareFedMatmAdjacenciesAdjkeyResultWithNulls",
    ]
):
    """Parse FED MATM adjacency resource details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC, ParserTag.VXLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMatmAdjacenciesAdjkeyResult:
        """Read MATM adjacency resource details."""
        lines = report(output)
        heading = lines.rows.popleft()
        if " ".join(heading.split()) != _HEADER or not lines.rows:
            raise ValueError(f"Invalid adjacency table: {heading}")
        line = lines.rows.popleft()
        cells = adjacency_cells(heading, line)
        if not cells[0].isdecimal():
            raise ValueError(f"Invalid adjacency: {line}")
        row = entry(Adjacency, _COLUMNS, cells[1:], line)
        times = []
        while lines.next_line.partition(":")[0].strip() in _TIMES:
            times.append(lines.rows.popleft())
        row.update(cast(Adjacency, labeled_fields(times, _TIMES)))
        if lines.take("RI Details:"):
            row["ri_details"] = _ri(lines)
        # The capture ends with an empty l3mri heading.
        lines.take("l3mri Details:")
        lines.finish()
        return {"adjacencies": {cells[0]: row}}
