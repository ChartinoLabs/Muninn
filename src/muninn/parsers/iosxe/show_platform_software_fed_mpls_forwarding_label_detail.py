"""Parse IOS-XE FED MPLS forwarding label details."""

import re
from collections.abc import Mapping
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    TypeVar,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_access import fed_lines, table_rows
from ._fed_ifm import entry
from ._fields import add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_mpls_forwarding_label_detail import (  # noqa: E501
        ShowFedMplsForwardingLabelDetailResultWithNulls,
    )


ObjectId = Annotated[str, SchemaDoc("MPLS object ID.")]
EosIndex = Annotated[str, SchemaDoc("End-of-stack index.")]


class Handles(TypedDict):
    """Adjacency and hardware handles for one EOS value."""

    adj_hdl: str
    hw_hdl: str


class Aal(TypedDict):
    """Label entry AAL programming."""

    id: str
    lbl: int
    eos: dict[EosIndex, Handles]
    deagg_vrf_id: str
    lspa_handle: str


class Eos(TypedDict):
    """End-of-stack object and its two forwarding references."""

    objid: str
    local_label: int
    flags: str
    flag_names: list[str]
    pdflags: str
    nobj0_type: str
    nobj0_id: str
    nobj1_type: str
    nobj1_id: str
    modify: NotRequired[int]
    bwalk: NotRequired[int]


class Rewrite(TypedDict):
    """AAL label rewrite and hardware identifiers."""

    id: str
    lbl: int
    smac: str
    dmac: str
    sub_type: str
    link_type: str
    adj_flags: str
    label_type: str
    rewrite_type: str
    rewrite_type_code: int
    vlan_id: str
    vrf_id: str
    ri: str
    ri_id: str
    phdl: str
    ref_cnt: NotRequired[int]
    si: str
    si_id: str
    di_id: str


class Adj(TypedDict):
    """MPLS or IP adjacency following a label."""

    objid: str
    link_type: str
    ifnum: str
    adj: str
    si: str
    ipv4: NotRequired[str]


class Label(TypedDict):
    """Label operations and their AAL and adjacency objects."""

    link_type: str
    local_label: int
    outlabel: list[int]
    flags: str
    flag_names: list[str]
    pdflags: str
    pdflag_names: list[str]
    adj_handle: str
    unsupported_recursion: int
    olbl_changed: int
    local_adj: int
    modify_cnt: NotRequired[int]
    bwalk_cnt: NotRequired[int]
    subwalk_cnt: NotRequired[int]
    collapsed_oce: str
    aal: NotRequired[Rewrite]
    adjacency: NotRequired[Adj]


class LoadBalance(TypedDict):
    """Load balancing object, walk counters and ECR hardware handles."""

    obj_id: str
    ecr_map_objid: str
    link_type: str
    num_choices: NotRequired[int]
    flags: str
    mpls_ecr: int
    local_label: int
    path_inhw: NotRequired[int]
    ecrh: str
    old_ecrh: str
    modify_cnt: NotRequired[int]
    bwalk_cnt: NotRequired[int]
    subwalk_cnt: NotRequired[int]
    finish_cnt: NotRequired[int]
    bwalk_req: int
    bwalk_in_prog: int
    bwalk_nested: int
    aal_ecr_id: str
    af: str
    ecr_type: str
    ref: NotRequired[int]
    aal_ecrh: str
    aal_ecrh_index: str
    hwhdl: str
    hw_handles: list[str]


class EcrAdjacency(TypedDict):
    """ECR adjacency or prefix adjacency hardware information."""

    is_mpls_adj: NotRequired[int]
    l3adj_flags: NotRequired[str]
    recirc_adj_id: NotRequired[str]
    ref: NotRequired[int]
    sih: str
    si_id: str
    di_id: str
    rih: str
    ri_id: str
    eos0: NotRequired[str]
    eos1: NotRequired[str]


class Ecr(TypedDict):
    """Enhanced ECR programming by adjacency ID."""

    objid: str
    llabel: int
    eos: int
    adj_count: NotRequired[int]
    mixed_adj: int
    reprogram_hw: int
    ecrhdl: str
    ecr_hwhdl: str
    mod_cnt: NotRequired[int]
    prev_npath: NotRequired[int]
    pmismatch: int
    pordermatch: int
    adjacencies: dict[ObjectId, EcrAdjacency]
    prefix_adjacencies: NotRequired[dict[ObjectId, EcrAdjacency]]


class ShowFedMplsForwardingLabelDetailResult(TypedDict):
    """MPLS label entry with special, EOS, or load balancing objects."""

    label: int
    nobj_type: str
    nobj_action: NotRequired[str]
    nobj_id: str
    lentry_hdl: str
    modify_cnt: NotRequired[int]
    backwalk_cnt: NotRequired[int]
    lspa_handle: NotRequired[str]
    aal: NotRequired[Aal]
    special_type: NotRequired[str]
    special_objid: NotRequired[str]
    eos: NotRequired[Eos]
    lb: NotRequired[LoadBalance]
    ecr: NotRequired[Ecr]
    labels: NotRequired[dict[ObjectId, Label]]


_T = TypeVar("_T", bound=Mapping[str, object])


def _read(lines: Lines, schema: type[_T], *rows: tuple[str, str]) -> _T:
    """Read consecutive labeled rows, converting fields by their schema."""
    fields: dict[str, object] = {}
    for pattern, keys in rows:
        row = lines.expect(pattern)
        fields.update(entry(schema, keys, [v or "" for v in row.groups()], row[0]))
    return cast(_T, fields)


def _aal(lines: Lines) -> Aal:
    row = lines.expect(r"AAL: id:(\S+) lbl:(\d+)")
    handles: dict[str, Handles] = {}
    for eos in table_rows(lines, r"eos(\d+):\[adj_hdl:(\S+), hw_hdl:(\S+)\]"):
        add(handles, eos[1], Handles(adj_hdl=eos[2], hw_hdl=eos[3]), eos[0])
    tail = lines.expect(r"deagg_vrf_id = (\S+) lspa_handle:(\S+)")
    return Aal(
        id=row[1],
        lbl=int(row[2]),
        eos=handles,
        deagg_vrf_id=tail[1],
        lspa_handle=tail[2],
    )


def _names(value: str) -> list[str]:
    return value.rstrip(",").split(",") if value else []


def _eos(lines: Lines) -> Eos:
    row = lines.expect(
        r"EOS:objid:(\S+) local_label:(\d+) flags:(\S+):\(([^)]*)\) pdflags:(\S+)"
    )
    eos = _read(
        lines,
        Eos,
        (
            r"nobj0:\(([^,]+), (\S+)\), nobj1:\(([^,]+), (\S+)\) "
            rf"modify:({NUMBER}) bwalk:({NUMBER})",
            "nobj0_type nobj0_id nobj1_type nobj1_id modify bwalk",
        ),
    )
    eos.update(
        objid=row[1],
        local_label=int(row[2]),
        flags=row[3],
        flag_names=_names(row[4]),
        pdflags=row[5],
    )
    return eos


def _rewrite(lines: Lines) -> Rewrite:
    return _read(
        lines,
        Rewrite,
        (r"AAL: id:(\S+) lbl:(\d+) smac:(\S+) dmac:(\S+)", "id lbl smac dmac"),
        (
            r"sub_type:(\S+) link_type:(\S+) adj_flags:(\S+) label_type:(\S+) "
            r"rewrite_type:(\S+)\((\d+)\)",
            "sub_type link_type adj_flags label_type rewrite_type rewrite_type_code",
        ),
        (
            r"vlan_id:(\S+) vrf_id:(\S+) ri:(\S+), ri_id:(\S+) "
            rf"phdl:(\S+), ref_cnt:({NUMBER})",
            "vlan_id vrf_id ri ri_id phdl ref_cnt",
        ),
        (r"si:(\S+), si_id:(\S+), di_id:(\S+)", "si si_id di_id"),
    )


def _label(lines: Lines, row: re.Match[str]) -> Label:
    flags = lines.expect(
        r"flags:(\S+):\(([^)]*)\) pdflags:(\S+):\(([^)]*)\) adj_handle:(\S+)"
    )
    label = _read(
        lines,
        Label,
        (
            r"unsupported recursion:(\d+) olbl_changed (\d+) local_adj:(\d+) "
            rf"modify_cnt:({NUMBER})",
            "unsupported_recursion olbl_changed local_adj modify_cnt",
        ),
        (
            rf"bwalk_cnt:({NUMBER}) subwalk_cnt:({NUMBER}) collapsed_oce:(\S+)",
            "bwalk_cnt subwalk_cnt collapsed_oce",
        ),
    )
    label.update(
        link_type=row[2],
        local_label=int(row[3]),
        outlabel=[int(row[4]), int(row[5])],
        flags=flags[1],
        flag_names=_names(flags[2]),
        pdflags=flags[3],
        pdflag_names=_names(flags[4]),
        adj_handle=flags[5],
    )
    if lines.next_line.startswith("AAL:"):
        label["aal"] = _rewrite(lines)
    if lines.next_line.startswith("ADJ:"):
        label["adjacency"] = _read(
            lines,
            Adj,
            (
                r"ADJ:objid:(\S+) \{link_type:(\S+) ifnum:(\S+), adj:(\S+), si:\s*(\S+)"
                r"(?:\s+IPv4:\s*(\S+))?\s*\}",
                "objid link_type ifnum adj si ipv4",
            ),
        )
    return label


def _lb(lines: Lines) -> LoadBalance:
    lb = _read(
        lines,
        LoadBalance,
        (
            r"LB:obj_id:(\S+) ecr_map_objid:(\S+) link_type:(\S+) "
            rf"num_choices:({NUMBER}) Flags:(\S+)",
            "obj_id ecr_map_objid link_type num_choices flags",
        ),
        (
            rf"mpls_ecr:(\d+) local_label:(\d+) path_inhw:({NUMBER}) "
            r"ecrh:(\S+) old_ecrh:(\S+)",
            "mpls_ecr local_label path_inhw ecrh old_ecrh",
        ),
        (
            rf"modify_cnt:({NUMBER}) bwalk_cnt:({NUMBER}) "
            rf"subwalk_cnt:({NUMBER}) finish_cnt:({NUMBER})",
            "modify_cnt bwalk_cnt subwalk_cnt finish_cnt",
        ),
        (
            r"bwalk:\[req:(\d+) in_prog:(\d+) nested:(\d+)\]",
            "bwalk_req bwalk_in_prog bwalk_nested",
        ),
        (
            rf"AAL: ecr:id:(\S+) af:(\S+) ecr_type:(\S+) ref:({NUMBER}) "
            r"ecrh:(\S+)\((\d+:\d+)\)",
            "aal_ecr_id af ecr_type ref aal_ecrh aal_ecrh_index",
        ),
    )
    handles = lines.expect(r"hwhdl:(\S+) ::([^,\s]+(?:,[^,\s]+)*)")
    lb["hwhdl"] = handles[1]
    lb["hw_handles"] = handles[2].split(",")
    return lb


def _ecr_adj(lines: Lines) -> EcrAdjacency:
    return _read(
        lines,
        EcrAdjacency,
        (
            r"sih:(\S+)\((\d+)\) di_id:(\S+) rih:(\S+)\((\d+)\)",
            "sih si_id di_id rih ri_id",
        ),
    )


def _ecr(lines: Lines) -> Ecr:
    ecr = _read(
        lines,
        Ecr,
        (
            r"Sw Enh ECR scale: objid:(\S+) llabel:(\d+) eos:(\d+) "
            rf"#adjs:({NUMBER}) mixed_adj:(\d+)",
            "objid llabel eos adj_count mixed_adj",
        ),
        (
            r"reprogram_hw:(\d+) ecrhdl:(\S+) ecr_hwhdl:(\S+)",
            "reprogram_hw ecrhdl ecr_hwhdl",
        ),
        (
            f"mod_cnt:({NUMBER}) prev_npath:({NUMBER}) "
            r"pmismatch:(\d+) pordermatch:(\d+)",
            "mod_cnt prev_npath pmismatch pordermatch",
        ),
    )
    ecr["adjacencies"] = {}
    for row in table_rows(
        lines, r"ecr_adj: id:(\S+) is_mpls_adj:(\d+) l3adj_flags:(\S+)"
    ):
        recirc = lines.expect(r"recirc_adj_id:(\S+)")
        adj = _ecr_adj(lines)
        handles = lines.expect(r"adj_lentry \[eos0:(\S+) eos1:(\S+)\]")
        adj.update(
            is_mpls_adj=int(row[2]),
            l3adj_flags=row[3],
            recirc_adj_id=recirc[1],
            eos0=handles[1],
            eos1=handles[2],
        )
        add(ecr["adjacencies"], row[1], adj, row[0])
    while prefix := lines.take(rf"ecr_prefix_adj: id:(\S+) \(ref:({NUMBER})\)"):
        adj = _ecr_adj(lines)
        if prefix[2].isdecimal():
            adj["ref"] = int(prefix[2])
        add(ecr.setdefault("prefix_adjacencies", {}), prefix[1], adj, prefix[0])
    return ecr


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) mpls forwarding label "
    r"(?P<label>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> mpls forwarding label "
    "<label> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) mpls forwarding label "
    r"(?P<label>[^\s|]+) detail",
    doc_template="show platform software fed <mode> mpls forwarding label <label> "
    "detail",
)
class ShowFedMplsForwardingLabelDetailParser(
    BaseParser[
        ShowFedMplsForwardingLabelDetailResult,
        "ShowFedMplsForwardingLabelDetailResultWithNulls",
    ]
):
    """Parse FED MPLS forwarding label details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedMplsForwardingLabelDetailResult:
        """Read MPLS forwarding label details."""
        lines = fed_lines(output)
        result = _read(
            lines,
            ShowFedMplsForwardingLabelDetailResult,
            (
                r"LENTRY:label:(\d+) nobj:\(([^,]+),\s*(?:(\S+) "
                r")?(\S+)\) lentry_hdl:(\S+)",
                "label nobj_type nobj_action nobj_id lentry_hdl",
            ),
            (
                rf"modify_cnt:({NUMBER}) backwalk_cnt:({NUMBER})",
                "modify_cnt backwalk_cnt",
            ),
        )
        if handle := lines.value(r"lspa_handle:(\S+)"):
            result["lspa_handle"] = handle
        if lines.next_line.startswith("AAL:"):
            result["aal"] = _aal(lines)
        if special := lines.take(r"objid:([^:]+):(\S+)"):
            result["special_type"], result["special_objid"] = special.groups()
        elif lines.next_line.startswith("EOS:"):
            result["eos"] = _eos(lines)
        elif lines.next_line.startswith("LB:"):
            result["lb"] = _lb(lines)
            if lines.next_line.startswith("Sw Enh ECR"):
                result["ecr"] = _ecr(lines)
        while row := lines.take(
            r"LABEL:objid:(\S+) link_type:(\S+) "
            r"local_label:(\d+) outlabel:\((\d+), (\d+)\)"
        ):
            add(result.setdefault("labels", {}), row[1], _label(lines, row), row[0])
        lines.finish()
        return result
