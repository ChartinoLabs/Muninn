"""Parse IOS-XE FED QoS scheduler output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_qos import HEX, QueueId, interface, numbers, report
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_scheduler import (
        ShowPlatformHardwareFedQosSchedulerResultWithNulls,
    )


Oid = Annotated[str, SchemaDoc("Scheduler object ID.")]
Tc = Annotated[str, SchemaDoc("Traffic class label.")]
Pg = Annotated[str, SchemaDoc("Output queue priority group.")]
RateType = Annotated[str, SchemaDoc("Rate column or row identifier.")]
BranchName = Annotated[str, SchemaDoc("Branch side.")]
LinkPoint = Annotated[str, SchemaDoc("Scheduler link point.")]
HseType = Annotated[str, SchemaDoc("Child scheduler type.")]
RoundRobin = Annotated[str, SchemaDoc("Round robin label.")]
VscId = Annotated[str, SchemaDoc("Virtual scheduling channel ID.")]
Rate = int | str


class InterfaceRate(TypedDict):
    """Interface scheduler rate and WFQ settings."""

    cir: NotRequired[Rate]
    eir_pir: NotRequired[Rate]
    is_eir: NotRequired[str]
    wfq_c: NotRequired[int]
    wfq_e: NotRequired[int]
    hw_id: str


class SystemGroup(TypedDict):
    """System port priority group and attached child OIDs in printed order."""

    c_pb: str
    cir: NotRequired[Rate]
    burst: NotRequired[Rate]
    tx_cir: NotRequired[Rate]
    tx_burst: NotRequired[Rate]
    eir_wfq: NotRequired[int]
    act_wfq: NotRequired[int]
    children: NotRequired[dict[HseType, list[str]]]


class Parent(TypedDict):
    """Parent scheduler and link parameters for one rate."""

    rate: NotRequired[Rate]
    burst: NotRequired[Rate]
    weight: NotRequired[int]
    hw_id: str
    link_point: str
    hse_type: str
    hse_oid: str


class Link(TypedDict):
    """Child scheduler at a branch link point."""

    link_type: str
    hse_type: str
    hse_oid: str


class Branch(TypedDict):
    """Branch ranges, weights and child links."""

    sp_start: int
    sp_count: int
    scheduling_type: str
    start: int
    count: int
    weights: NotRequired[list[int]]
    links: dict[LinkPoint, Link]


class Hierarchy(TypedDict):
    """OQHSE or CSTSE scheduler."""

    mode: str
    parents: dict[RateType, Parent]
    branches: dict[BranchName, Branch]


class Child(TypedDict):
    """Child VSC and its location."""

    hse_type: str
    voq_id: str
    in_device: str
    in_slice: str


class Service(TypedDict):
    """Service scheduler parent rates and child VSCs."""

    parents: dict[RateType, Parent]
    children: dict[Oid, Child]


class InterfaceSetting(TypedDict):
    """Credit and transmit configuration."""

    mode: str
    credit: NotRequired[int]
    transmit: NotRequired[int]
    weight: NotRequired[int]


class PriorityGroup(TypedDict, total=False):
    """Output queues and group limits."""

    credit_cir: Rate
    credit_burst: Rate
    transmit_cir: Rate
    transmit_burst: Rate
    weights_pir: int
    weights_actual: int
    oq_list: list[str]


class OutputQueue(TypedDict, total=False):
    """Priority group, rates and optional weights."""

    oqpg_associated: str
    credit_pir: Rate
    credit_burst: Rate
    transmit_pir: Rate
    transmit_burst: Rate
    uc_weight: int
    mc_weight: int
    oqse_oid: str


class Credit(TypedDict, total=False):
    """LPSE main interface OQSE rates."""

    credit_cir: Rate
    credit_cir_burst: Rate
    credit_pir: Rate
    credit_pir_burst: Rate


class Lpse(TypedDict, total=False):
    """Logical port scheduler configuration."""

    oid: str
    cir_weight: list[int]
    eir_weight: list[int]
    main_interface_oqse: dict[Oid, Credit]
    total_attached_oqses: int
    priority_queue_cir_rate: Rate
    priority_queue_cir_burst: Rate
    sub_interface_port_pir_rate: Rate
    sub_interface_port_pir_burst: Rate


class Vsc(TypedDict, total=False):
    """VOQ and scheduling channel parameters."""

    in_device: str
    in_slice: str
    voq_id: str
    vsc_pir: Rate
    vsc_burst: Rate


class Oqse(TypedDict, total=False):
    """Output queue scheduler and VSCs by round robin label."""

    oq_id: str
    scheduling_mode: str
    credit_cir: Rate
    credit_cir_burst: Rate
    credit_pir: Rate
    credit_pir_burst: Rate
    transmit_pir: Rate
    transmit_pir_burst: Rate
    rr_weights: list[int]
    rr_weights_actual: list[int]
    round_robin: dict[RoundRobin, dict[VscId, Vsc]]


class ShowPlatformHardwareFedQosSchedulerResult(TypedDict):
    """Port scheduler configuration and the reported hierarchy."""

    interface: str
    interface_id: str
    interface_sch_oid: NotRequired[str]
    system_port_sch_oid: NotRequired[str]
    priority_propagation: NotRequired[str]
    sub_interface_q_mode: NotRequired[str]
    logical_port: NotRequired[str]
    tc_profile_sdk_oid: str
    voq_offsets: dict[Tc, int]
    interface_rates: NotRequired[dict[Oid, dict[RateType, InterfaceRate]]]
    system_ports: NotRequired[dict[Oid, dict[Pg, SystemGroup]]]
    oqhse: NotRequired[dict[Oid, Hierarchy]]
    cstse: NotRequired[dict[Oid, Hierarchy]]
    svcse: NotRequired[dict[Oid, Service]]
    interface_scheduler: NotRequired[dict[RateType, InterfaceSetting]]
    oqpg: NotRequired[dict[Pg, PriorityGroup]]
    output_queues: NotRequired[dict[QueueId, OutputQueue]]
    lpse_oid: NotRequired[str]
    lpse: NotRequired[Lpse]
    oqse: NotRequired[dict[Oid, Oqse]]


def _rate(cell: str) -> Rate:
    return int(cell) if cell.isdecimal() else cell


def _rates(**cells: str) -> dict[str, Rate]:
    """Keep named rates such as SDK Default while omitting absent readings."""
    return {key: _rate(cell) for key, cell in cells.items() if not is_placeholder(cell)}


def _cells(text: str) -> list[str]:
    return [cell.strip() for cell in text.split("|")]


def _row(lines: Lines, width: int) -> tuple[str, list[str]]:
    line = lines.expect(r"\| .+ \|")[0]
    cells = _cells(line[1:-1])
    if len(cells) != width:
        raise ValueError(f"Invalid scheduler row: {line}")
    return line, cells


def _ints(line: str, items: list[str]) -> list[int]:
    return [v for cell in items if (v := counter_value(cell, line)) is not None]


def _header(lines: Lines) -> ShowPlatformHardwareFedQosSchedulerResult:
    lines.expect(r"\| Scheduler Configuration \|")
    h = lines.expect(rf"Interface : (\S+) \(({HEX})\)")
    data: dict[str, object] = {"interface": interface(h[1]), "interface_id": h[2]}
    if lines.take(r"\| Port Scheduler Configuration \|"):
        data["interface_sch_oid"] = lines.expect(r"\| Interface SCH OID : (.+) \|")[1]
        data["system_port_sch_oid"] = lines.expect(r"\| System Port SCH OID : (.+) \|")[
            1
        ]
    for label, key in (
        ("Priority Propagation", "priority_propagation"),
        ("Sub-interface Q Mode", "sub_interface_q_mode"),
        ("Logical Port", "logical_port"),
    ):
        if value := lines.value(rf"\| {label} : (.+) \|"):
            data[key] = value
    data["tc_profile_sdk_oid"] = lines.expect(r"\| TC Profile : SDK OID : (\d+)")[1]
    tc = lines.expect(r"\| : TC : (.+) \|")
    keys = _cells(tc[1])
    if len(keys) != len(set(keys)):
        raise ValueError(f"Duplicate traffic class: {tc[0]}")
    offsets = lines.expect(r"\| : VOQ Offset : (.+)")
    data["voq_offsets"] = numbers(offsets[0], " ".join(keys), _cells(offsets[1]))
    lines.expect(r"\| Interface Scheduler Configuration \|")
    return cast(ShowPlatformHardwareFedQosSchedulerResult, data)


def _interface_rates(lines: Lines) -> dict[str, dict[str, InterfaceRate]]:
    lines.expect(
        re.escape("| OID | C/T-R | CIR | EIR/PIR | IS_EIR | WFQ Weights | H/W Id |")
    )
    rates: dict[str, dict[str, InterfaceRate]] = {}
    while lines.next_line.startswith("| ") and not lines.next_line.startswith(
        "| System Port"
    ):
        line, c = _row(lines, 7)
        weights = re.fullmatch(rf"C\(({NUMBER}) ?\) E\(({NUMBER}) ?\)", c[5])
        if not weights or not c[0].isdecimal() or not c[6].isdecimal():
            raise ValueError(f"Invalid scheduler rate: {line}")
        entry = InterfaceRate(
            **_rates(cir=c[2], eir_pir=c[3]),
            **numbers(line, "wfq_c wfq_e", [weights[1], weights[2]]),
            hw_id=c[6],
        )
        if not is_placeholder(c[4]):
            entry["is_eir"] = c[4]
        add(rates.setdefault(c[0], {}), c[1], entry, line)
    if not rates:
        raise ValueError(f"Missing scheduler rates: {lines.next_line}")
    return rates


def _system_ports(lines: Lines) -> dict[str, dict[str, SystemGroup]]:
    lines.expect(r"\| System Port - Scheduler Configuration \|")
    lines.expect(
        re.escape(
            "| OID | C-P/B | CIR | Burst | TX-CIR | TX-Burst |"
            " EIR WFQ | ACT WFQ | PG Type | Child Type | Child OID |"
        )
    )
    ports: dict[str, dict[str, SystemGroup]] = {}
    oid = ""
    group = None
    while lines.rows and not lines.next_line.startswith("| OQHSE "):
        line, c = _row(lines, 11)
        if not any(c[:9]) and c[9] and c[10].isdecimal() and group:
            # Both links can point to the very same child.
            group.setdefault("children", {}).setdefault(c[9], []).append(c[10])
            continue
        oid = c[0] or oid
        if not oid.isdecimal() or not c[1] or not c[8] or any(c[9:]):
            raise ValueError(f"Invalid system port: {line}")
        group = SystemGroup(
            c_pb=c[1],
            **_rates(cir=c[2], burst=c[3], tx_cir=c[4], tx_burst=c[5]),
            **numbers(line, "eir_wfq act_wfq", c[6:8]),
        )
        add(ports.setdefault(oid, {}), c[8], group, line)
    if not ports:
        raise ValueError(f"Missing system ports: {lines.next_line}")
    return ports


def _parent(line: str, c: list[str]) -> Parent:
    if len(c) != 8 or not c[3].isdecimal() or c[4] != "PARENT" or not c[7].isdecimal():
        raise ValueError(f"Invalid scheduler parent: {line}")
    return Parent(
        **_rates(rate=c[0], burst=c[1]),
        **numbers(line, "weight", [c[2]]),
        hw_id=c[3],
        link_point=c[5],
        hse_type=c[6],
        hse_oid=c[7],
    )


def _branch(lines: Lines, h: re.Match[str]) -> Branch:
    branch = Branch(
        sp_start=int(h[2]),
        sp_count=int(h[3]),
        scheduling_type=h[4],
        start=int(h[5]),
        count=int(h[6]),
        links={},
    )
    if weights := lines.take(r"(?:\| ){8}: (.+)"):
        branch["weights"] = _ints(weights[0], weights[1].split())
    while link := lines.take(r"(?:\| ){9}(\S+) \| (\d+) \| \| \|"):
        child = lines.expect(r"(?:\| ){8}CHILD \| \| \| (\S+) \| (\d+) \|")
        entry = Link(link_type=link[1], hse_type=child[1], hse_oid=child[2])
        add(branch["links"], link[2], entry, link[0])
    return branch


_HSE_HEADER = (
    "| OID | MODE | C/E/P-IR | Rate | Burst | Weight | H/W Id | Parent/Child |"
    " Branch [L/R-SP(S:C) WFQ(S:C)] | Link point | HSE Type | HSE OID |"
)
_BRANCH = (
    r"(?:\| ){9}(\S+) \[SP\( ?(\d+): (\d+)\) ([^ (]+) ?\( ?(\d+): (\d+)\)\] \| \| \| \|"
)


def _hierarchy(lines: Lines, kind: str) -> dict[str, Hierarchy]:
    lines.expect(rf"\| {kind} - Scheduler Configuration \|")
    entries: dict[str, Hierarchy] = {}
    while lines.take(re.escape(_HSE_HEADER)):
        line, c = _row(lines, 12)
        if not c[0].isdecimal() or not c[1] or c[8]:
            raise ValueError(f"Invalid {kind} scheduler: {line}")
        entry = Hierarchy(mode=c[1], parents={}, branches={})
        add(entries, c[0], entry, line)
        add(entry["parents"], c[2], _parent(line, c[3:8] + c[9:]), line)
        while re.match(r"\| \| \| [^|]", lines.next_line):
            line, c = _row(lines, 12)
            if c[8]:
                raise ValueError(f"Unexpected branch in parent: {line}")
            add(entry["parents"], c[2], _parent(line, c[3:8] + c[9:]), line)
        while h := lines.take(_BRANCH):
            add(entry["branches"], h[1], _branch(lines, h), h[0])
    return entries


def _service(lines: Lines) -> dict[str, Service]:
    lines.expect(r"\| SVCSE - Scheduler Configuration \|")
    lines.expect(
        re.escape(
            "| OID | C/E/P-IR | Rate | Burst | Weight | H/W Id | Parent/VSC |"
            " Link point | HSE Type | HSE OID | VOQ ID | In-Device | In-Slice |"
        )
    )
    entries: dict[str, Service] = {}
    entry = None
    while lines.rows:
        line = lines.expect(r"\| .+ \|")[0]
        c = _cells(line[1:-1])
        # Some parent rows end early, within the empty VSC columns.
        if len(c) not in (11, 13) or (c[0] and not c[0].isdecimal()):
            raise ValueError(f"Invalid SVCSE row: {line}")
        if c[0].isdecimal():
            entry = Service(parents={}, children={})
            add(entries, c[0], entry, line)
        if entry is None:
            raise ValueError(f"Missing service OID: {line}")
        if c[1] and not any(c[10:]):
            add(entry["parents"], c[1], _parent(line, c[2:10]), line)
        elif (
            not any(c[:6])
            and c[6] == "CHILD"
            and not c[7]
            and len(c) == 13
            and all(c[8:])
        ):
            child = Child(hse_type=c[8], voq_id=c[10], in_device=c[11], in_slice=c[12])
            add(entry["children"], c[9], child, line)
        else:
            raise ValueError(f"Invalid service scheduler: {line}")
    if not entries:
        raise ValueError("Missing service schedulers")
    return entries


def _matrix(
    lines: Lines, headers: list[str], fields: dict[str, str]
) -> dict[str, dict[str, object]]:
    """Transpose the scheduler's labeled rows into entries by column."""
    data: dict[str, dict[str, object]] = {}
    for key in headers:
        add(data, key, {}, " | ".join(headers))
    for pattern, field in fields.items():
        if not (row := lines.take(r"\| " + pattern + r" (.+) \|")):
            continue
        cells = _cells(row[1])
        if len(cells) != len(data):
            raise ValueError(f"Invalid scheduler columns: {row[0]}")
        for entry, cell in zip(data.values(), cells, strict=True):
            _cell(entry, field, cell, row[0])
    if not any(data.values()):
        raise ValueError(f"Missing scheduler matrix rows: {lines.next_line}")
    return data


def _cell(entry: dict[str, object], field: str, cell: str, line: str) -> None:
    if field == "oq_list" and (not cell or not is_placeholder(cell)):
        if not all(q.isdecimal() for q in cell.split()):
            raise ValueError(f"Invalid OQ list: {line}")
        entry[field] = cell.split()
    elif is_placeholder(cell):
        return
    elif field == "weights":
        entry.update(numbers(line, "uc_weight mc_weight", cell.split(" : ")))
    elif field in {"voq_id", "oqpg_associated", "in_device", "in_slice"}:
        entry[field] = cell
    elif field.startswith("weights_"):
        entry[field] = counter_value(cell, line)
    else:
        entry[field] = _rate(cell)


def _groups(lines: Lines) -> dict[str, PriorityGroup]:
    lines.expect(r"\| Interface Scheduler - OQPG Configuration \|")
    header = lines.expect(r"\| PG TYPE \|\| (.+) \|")
    data = _matrix(
        lines,
        _cells(header[1]),
        {
            r"\|Credit CIR \|\|": "credit_cir",
            r"RR \|Credit Burst \|\|": "credit_burst",
            r"\|Transmit CIR \|\|": "transmit_cir",
            r"\|Transmit Burst\|\|": "transmit_burst",
            r"WFQ\|Weights PIR \|\|": "weights_pir",
            r"\|Weights Actual\|\|": "weights_actual",
            r"OQ List \|\|": "oq_list",
        },
    )
    return cast(dict[str, PriorityGroup], data)


def _queues(lines: Lines, result: ShowPlatformHardwareFedQosSchedulerResult) -> None:
    lines.expect(r"\| LPSE/OQSE <-> OQPG Configuration \|")
    keys = _cells(lines.expect(r"\| OQ Number \|\| (.+) \|")[1])
    queues = _matrix(
        lines,
        keys,
        {
            r"OQPG Associated \|\|": "oqpg_associated",
            r"Credit PIR \|\|": "credit_pir",
            r"Credit Burst \|\|": "credit_burst",
            r"Transmit PIR \|\|": "transmit_pir",
            r"Transmit Burst \|\|": "transmit_burst",
            r"Weights : UC : MC \|\|": "weights",
        },
    )
    # The LPSE OID spans the LPSE-OQ columns. Each other OQ has its own OID.
    row = lines.expect(r"\| (?:OQSE OID \|\| LPSE OID :|LPSE OID \|\|) (.+) \|")
    lpse, *oids = _cells(row[1])
    direct = [key for key in keys if not key.startswith("LPSE-")]
    if len(direct) != len(oids):
        raise ValueError(f"Invalid OQSE OIDs: {row[0]}")
    for key, oid in zip(direct, oids, strict=True):
        if not is_placeholder(oid):
            queues[key]["oqse_oid"] = oid
    result["output_queues"] = cast(dict[str, OutputQueue], queues)
    if not is_placeholder(lpse):
        result["lpse_oid"] = lpse


def _lpse(lines: Lines) -> Lpse:
    lines.expect(r"\| LPSE Configuration \|")
    entry = Lpse(oid=lines.expect(r"\| LPSE OID : (.+) \|")[1])
    cir = lines.expect(r"\| LPSE CIR Weight : (.+)")
    eir = lines.expect(r"\| LPSE EIR Weight : (.+)")
    entry["cir_weight"] = _ints(cir[0], cir[1].split(" : "))
    entry["eir_weight"] = _ints(eir[0], eir[1].split(" : "))
    if row := lines.take(r"\| LPSE Main Interface OQSE : (.+) \|"):
        data = _matrix(
            lines,
            _cells(row[1]),
            {
                "LPSE OQSE Credit CIR :": "credit_cir",
                "LPSE OQSE Credit CIR Burst:": "credit_cir_burst",
                "LPSE OQSE Credit PIR :": "credit_pir",
                "LPSE OQSE Credit PIR Burst:": "credit_pir_burst",
            },
        )
        entry["main_interface_oqse"] = cast(dict[str, Credit], data)
        if (
            total := lines.number(rf"\| LPSE Total Attached OQSEs : ({NUMBER})")
        ) is not None:
            entry["total_attached_oqses"] = total
    else:
        for label, key in (
            ("CIR (Priority Queue)", "priority_queue_cir"),
            ("PIR (Sub-Interface Port)", "sub_interface_port_pir"),
        ):
            for kind in ("Rate", "Burst"):
                value = lines.expect(
                    re.escape(f"| LPSE {label} {kind} : ") + r"(.+) \|"
                )[1]
                if not is_placeholder(value):
                    cast(dict[str, object], entry)[key + "_" + kind.lower()] = _rate(
                        value
                    )
    return entry


def _channels(lines: Lines, row: re.Match[str]) -> dict[str, Vsc]:
    devices = _cells(row[2])
    slices = lines.expect(r"\| \|\| In Slice \| (.+) \|")
    ids = lines.expect(r"\| \|\| VSC ID \| (.+) \|")
    data = _matrix(
        lines,
        _cells(ids[1]),
        {
            r"\|\| VOQ ID \|": "voq_id",
            r"\|\| VSC PIR \|": "vsc_pir",
            r"\|\| VSC Burst \|": "vsc_burst",
        },
    )
    for name, cells, line in (
        ("in_device", devices, row[0]),
        ("in_slice", _cells(slices[1]), slices[0]),
    ):
        if len(cells) != len(data):
            raise ValueError(f"Invalid VSC locations: {line}")
        for entry, cell in zip(data.values(), cells, strict=True):
            _cell(entry, name, cell, line)
    return cast(dict[str, Vsc], data)


def _oqse(lines: Lines) -> dict[str, Oqse]:
    lines.expect(r"\| OQSE <-> VOQ-VSC Configuration \|")
    entries: dict[str, Oqse] = {}
    while lines.rows:
        h = lines.expect(r"\| OQSE OID : (.+) \|")
        data: dict[str, object] = {
            "oq_id": lines.expect(r"\| OQ ID : (\d+) \|")[1],
            "scheduling_mode": lines.expect(r"\| Scheduling Mode : (.+) \|")[1],
        }
        while row := lines.take(
            r"\| ((?:Credit CIR|Credit PIR|Transmit PIR)(?: Burst)?"
            r"|RR Weights(?: Actual)?) : (.+) \|"
        ):
            key = row[1].lower().replace(" ", "_")
            if key.startswith("rr_"):
                add(data, key, _ints(row[0], row[2].split(" : ")), row[0])
            elif not is_placeholder(row[2]):
                add(data, key, _rate(row[2]), row[0])
        rr: dict[str, dict[str, Vsc]] = {}
        while group := lines.take(r"\| (RR\d+) \|\| In Device \| (.+) \|"):
            add(rr, group[1], _channels(lines, group), group[0])
        if rr:
            data["round_robin"] = rr
        add(entries, h[1], cast(Oqse, data), h[0])
    if not entries:
        raise ValueError("Missing OQSE configuration")
    return entries


def _queue_scheduler(
    lines: Lines, result: ShowPlatformHardwareFedQosSchedulerResult
) -> None:
    rates: dict[str, InterfaceSetting] = {}
    while credit := lines.take(rf"\| \| Credit : ({NUMBER}) \|"):
        row = lines.expect(rf"\| (\S+) \[(\S+)\] \| Transmit : ({NUMBER}) \|")
        entry = InterfaceSetting(
            mode=row[2],
            **numbers(row[0], "credit transmit", [credit[1], row[3]]),
        )
        if (weight := lines.number(rf"\| \| Weight : ({NUMBER}) \|")) is not None:
            entry["weight"] = weight
        add(rates, row[1], entry, row[0])
    if not rates:
        raise ValueError(f"Missing scheduler rates: {lines.next_line}")
    result["interface_scheduler"] = rates
    result["oqpg"] = _groups(lines)
    _queues(lines, result)
    result["lpse"] = _lpse(lines)
    result["oqse"] = _oqse(lines)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos schedule"
    r" interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed <mode> qos schedule interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos schedule"
    r" interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed switch <switch> qos schedule interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos scheduler"
    r" sdk interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed <mode> qos scheduler sdk interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos scheduler"
    r" sdk interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed switch <switch> qos scheduler sdk"
        " interface <interface>"
    ),
)
class ShowPlatformHardwareFedQosSchedulerParser(
    BaseParser[
        ShowPlatformHardwareFedQosSchedulerResult,
        "ShowPlatformHardwareFedQosSchedulerResultWithNulls",
    ]
):
    """Parse FED QoS scheduler output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedQosSchedulerResult:
        """Read the reported QoS scheduler data."""
        lines = report(output)
        # The hierarchy layout uses rows of empty cells as spacers.
        lines = Lines.from_rows([row for row in lines.rows if row.strip("| ")])
        result = _header(lines)
        if lines.next_line.startswith("| OID |"):
            result["interface_rates"] = _interface_rates(lines)
            result["system_ports"] = _system_ports(lines)
            result["oqhse"] = _hierarchy(lines, "OQHSE")
            result["cstse"] = _hierarchy(lines, "CSTSE")
            result["svcse"] = _service(lines)
        else:
            _queue_scheduler(lines, result)
        return result
