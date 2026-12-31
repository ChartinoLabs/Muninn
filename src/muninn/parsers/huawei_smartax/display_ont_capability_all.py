"""Parse Huawei SmartAX display ont capability all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    BREAK,
    FSP,
    Location,
    OntId,
    blocks,
    counts,
    fields,
    insert,
    lines,
    match,
    number,
    port,
    present,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_capability_all import (
        DisplayOntCapabilityAllResultWithNulls,
    )

TContId = Annotated[str, SchemaDoc("T-CONT ID.")]


class Capability(TypedDict, total=False):
    """ONT equipment, capacities and supported functions."""

    description: str
    equipment_id: str
    uplink_pon_ports: int
    pots_ports: int
    eth_ports: int
    vdsl_ports: int
    tdm_ports: int
    moca_ports: int
    catv_ani_ports: int
    catv_uni_ports: int
    gem_ports: int
    ip_configuration: str
    traffic_schedulers: int
    t_conts: int
    flow_control_type: str
    optical_power_control_capability: str
    ont_type: str
    extended_omci_message_format: str
    voip_configuration_method: str
    voip_signalling_protocol: str
    ethoam: str
    single_ring_check: str
    multicast_encrypt: str
    multi_channel: str
    fit_ap: str
    pqs_by_t_cont: dict[TContId, int]


_CAPABILITY_LABELS = {
    "ONT description": "description",
    "Equipment ID": "equipment_id",
    "Number of uplink PON ports": "uplink_pon_ports",
    "Number of POTS ports": "pots_ports",
    "Number of ETH ports": "eth_ports",
    "Number of VDSL ports": "vdsl_ports",
    "Number of TDM ports": "tdm_ports",
    "Number of MOCA ports": "moca_ports",
    "Number of CATV ANI ports": "catv_ani_ports",
    "Number of CATV UNI ports": "catv_uni_ports",
    "Number of GEM ports": "gem_ports",
    "IP configuration": "ip_configuration",
    "Number of Traffic Schedulers": "traffic_schedulers",
    "Number of T-CONTs": "t_conts",
    "The type of flow control": "flow_control_type",
    "ONT optical module power control capability": "optical_power_control_capability",
    "ONT type": "ont_type",
    "Extended OMCI message format": "extended_omci_message_format",
    "VoIP configuration method": "voip_configuration_method",
    "VoIP signalling protocol": "voip_signalling_protocol",
    "ETHOAM": "ethoam",
    "Single ring check": "single_ring_check",
    "Multicast encrypt": "multicast_encrypt",
    "Multi channel": "multi_channel",
    "Fit AP": "fit_ap",
}


class DisplayOntCapabilityAllResult(TypedDict):
    """Hardware capabilities per port and ONT, and reported online count."""

    ports: dict[Location, dict[OntId, Capability]]
    online: NotRequired[int]


def _capability(rows: list[str]) -> tuple[str, Capability]:
    attributes = []
    queues: dict[str, int | None] = {}
    ont = ""
    for row in rows:
        if found := re.fullmatch(r"ONT ID:\s*(\d+)", row):
            if ont:
                raise ValueError(f"Duplicate ONT ID: {row}")
            ont = found[1]
        elif pq := re.fullmatch(r"Number of PQs in T-CONT\s+(\d+):\s*(\S+)", row):
            count = number(pq[2], row) if present(pq[2]) else None
            insert(queues, pq[1], count, row)
        else:
            attributes.append(row)
    data = fields(
        attributes,
        _CAPABILITY_LABELS,
        uplink_pon_ports=int,
        pots_ports=int,
        eth_ports=int,
        vdsl_ports=int,
        tdm_ports=int,
        moca_ports=int,
        catv_ani_ports=int,
        catv_uni_ports=int,
        gem_ports=int,
        traffic_schedulers=int,
        t_conts=int,
    )
    if reported := {key: n for key, n in queues.items() if n is not None}:
        data["pqs_by_t_cont"] = reported
    if not ont or not data:
        raise ValueError(f"Incomplete ONT capabilities: {rows}")
    return ont, cast(Capability, data)


@register(OS.HUAWEI_SMARTAX, "display ont capability all")
class DisplayOntCapabilityAllParser(
    BaseParser[DisplayOntCapabilityAllResult, "DisplayOntCapabilityAllResultWithNulls"]
):
    """Parse display ont capability all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntCapabilityAllResult:
        """Read the reported ont capability all data."""
        output = re.sub(
            r"ONT optical module power\s+control capability:",
            "ONT optical module power control capability:",
            output,
        )
        rows = table(
            lines(output, BREAK), "ONT Hardware Capability / Status Information"
        )
        total = match(r"The total of online ONTs are:\s*(\S+)", rows.pop())
        result = cast(
            DisplayOntCapabilityAllResult,
            dict(counts(total[0], online=total[1]), ports={}),
        )
        for header, body in blocks(rows, rf"F/S/P:\s*({FSP})"):
            ont, entry = _capability(body)
            insert(
                result["ports"].setdefault(port(header[1]), {}), ont, entry, header[0]
            )
        return result
