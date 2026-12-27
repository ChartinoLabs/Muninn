"""Parse IOS-XE FED MPLS LSPA records."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_access import VrfId, fed_lines
from ._fields import add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_mpls_lspa_all import (
        ShowFedMplsLspaAllResultWithNulls,
    )

Record = Annotated[str, SchemaDoc("NPD LSPA record handle.")]


class Key(TypedDict):
    """Two prefix GID and VPN label pairs in printed order."""

    prefix_gids: list[str]
    vpn_labels: list[int]
    mode: int


class Sdk(TypedDict):
    """SDK VPN encapsulation and destination."""

    gid: str
    oid: str
    bgp_nh: str
    vpn_label: int
    encap_dst_oid: str
    object_type: str
    object_oid: str


class Lspa(TypedDict):
    """NPD record, path information, and SDK objects."""

    lspa: str
    rm_hdl: str
    mode: str
    ref_cnt: NotRequired[int]
    key: Key
    vpn_encap_gid: str
    l3nh_oid: str
    paths: NotRequired[int]
    dst_oid: str
    sdk: NotRequired[Sdk]


class ShowFedMplsLspaAllResult(TypedDict):
    """LSPA records by VRF ID and record handle."""

    number_of_entries: NotRequired[int]
    vrfs: dict[VrfId, dict[Record, Lspa]]


def _key(lines: Lines) -> Key:
    row = lines.expect(
        r"lspakey\[pfx1_gid,vpnlbl\]:\[(\d+),(\d+)\]\[(\d+),(\d+)\] mode:(\d+)"
    )
    return Key(
        prefix_gids=[row[1], row[3]],
        vpn_labels=[int(row[2]), int(row[4])],
        mode=int(row[5]),
    )


def _sdk(lines: Lines) -> Sdk:
    row = lines.expect(
        r"SDK: vpn_enap:gid:(\S+) oid:(\S+) vpn_prop\[bgp_nh,vpn_lbl\]:\[(\d+),(\d+)\]"
    )
    obj = lines.expect(r"encap_dst_oid:(\S+) (\S+)\(oid=(\S+)\)")
    return Sdk(
        gid=row[1],
        oid=row[2],
        bgp_nh=row[3],
        vpn_label=int(row[4]),
        encap_dst_oid=obj[1],
        object_type=obj[2],
        object_oid=obj[3],
    )


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) mpls lspa all",
    doc_template="show platform software fed switch <switch> mpls lspa all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) mpls lspa all",
    doc_template="show platform software fed <mode> mpls lspa all",
)
class ShowFedMplsLspaAllParser(
    BaseParser[ShowFedMplsLspaAllResult, "ShowFedMplsLspaAllResultWithNulls"]
):
    """Parse FED MPLS LSPA records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedMplsLspaAllResult:
        """Read MPLS LSPA records."""
        lines = fed_lines(output)
        count = lines.expect(
            rf"Detailed LSPA info for all LSPA: \(# of entries:({NUMBER})\)"
        )
        result = ShowFedMplsLspaAllResult(vrfs={})
        if count[1].isdecimal():
            result["number_of_entries"] = int(count[1])
        while lines.rows:
            row = lines.expect(
                r"LSPA:NPD:lspa_rec:(\S+) lspa:(\S+) "
                rf"rm_hdl:(\S+) mode:(\S+) ref_cnt:({NUMBER})"
            )
            key = _key(lines)
            path = lines.expect(
                r"lspa:\[vrf_id:(\d+) vpn_encap_gid:(\S+) "
                rf"l3nh_oid:(\S+) paths:({NUMBER}) dst_oid:(\S+)\]"
            )
            record = Lspa(
                lspa=row[2],
                rm_hdl=row[3],
                mode=row[4],
                key=key,
                vpn_encap_gid=path[2],
                l3nh_oid=path[3],
                dst_oid=path[5],
            )
            if lines.next_line.startswith("SDK:"):
                record["sdk"] = _sdk(lines)
            if row[5].isdecimal():
                record["ref_cnt"] = int(row[5])
            if path[4].isdecimal():
                record["paths"] = int(path[4])
            add(result["vrfs"].setdefault(path[1], {}), row[1], record, row[0])
        if not result["vrfs"] and result.get("number_of_entries") != 0:
            raise ValueError("Missing LSPA records")
        return result
