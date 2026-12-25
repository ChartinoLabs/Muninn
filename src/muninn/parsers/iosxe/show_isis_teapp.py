"""Parse 'show isis teapp' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    NUMBER,
    TAG,
    check_key,
    fields,
    interface,
    lines,
    number,
    read_fields,
    sections,
)
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_teapp import ShowIsisTeappResultWithNulls


TopologyId = Annotated[str, SchemaDoc("Hexadecimal topology ID.")]
ApplicationType = Annotated[str, SchemaDoc("TE application type.")]


class TeInterface(TypedDict):
    """Traffic engineering attributes for an interface."""

    handle: str
    affinity_set: NotRequired[int]
    affinity_bits: NotRequired[int]
    te_metric_set: NotRequired[int]
    te_metric: NotRequired[int]
    extended_affinity_set: NotRequired[int]
    extended_affinity_length: NotRequired[int]


class TeApplication(TypedDict):
    """TE application status and interface settings."""

    enabled: NotRequired[int]
    router_id: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, TeInterface]]


class Performance(TypedDict):
    """Interface performance measurements and anomaly indicators."""

    idb_number: NotRequired[int]
    min: NotRequired[int]
    max: NotRequired[int]
    avg: NotRequired[int]
    var: NotRequired[int]
    min_max_anomaly: NotRequired[int]
    avg_anomaly: NotRequired[int]
    is_loss_set: NotRequired[int]
    loss: NotRequired[int]
    loss_anomaly: NotRequired[int]


class TeInstance(TypedDict, total=False):
    """Application and measurement sections for an instance."""

    topologies: dict[TopologyId, dict[ApplicationType, TeApplication]]
    performance: dict[InterfaceName, Performance]


class ShowIsisTeappResult(TypedDict):
    """TE application information by IS-IS tag."""

    tags: dict[IsisInstance, TeInstance]


_PM = "ISIS TE Attr PM Information:"
_APP = re.compile(
    r"ISIS TEAPP Information: Topology\(ID:(\S+)\) "
    rf"Type:(\S+), Enabled:({NUMBER}), Router ID:(\S+)"
)
_IF = re.compile(r"Interface\(hdl:(\S+)\): (\S+)")
_ATTRS = (
    (r"Affinity: set (\d+), affinity_bits (\d+)", "affinity_set affinity_bits"),
    (r"TE Metric: set (\d+), te_metric (\d+)", "te_metric_set te_metric"),
    (
        r"Extended Affinity: set (\d+), length (\d+),",
        "extended_affinity_set extended_affinity_length",
    ),
)
_MEASUREMENT = re.compile(
    rf"(\S+): IDB num:({NUMBER}) Min:({NUMBER}) Max:({NUMBER})"
    rf"(?: Min-max-anomaly:({NUMBER}))?"
    rf" Avg:({NUMBER})(?: Avg-anomaly:({NUMBER}))? Var:({NUMBER})"
)


def _measurements(rows: list[str]) -> dict[str, Performance]:
    measurements: dict[str, Performance] = {}
    if not rows:
        return measurements
    for match, details in sections(rows, _MEASUREMENT):
        name = interface(match[1])
        check_key(measurements, name, match[0])
        entry = Performance()
        fields(
            entry,
            match[0],
            idb_number=number(match[2]),
            min=number(match[3]),
            max=number(match[4]),
            min_max_anomaly=number(match[5]),
            avg=number(match[6]),
            avg_anomaly=number(match[7]),
            var=number(match[8]),
        )
        for row in details:
            loss = re.fullmatch(
                rf"Is-Loss-set:({NUMBER}) Loss:({NUMBER}) Loss-anomaly:({NUMBER})", row
            )
            if not loss:
                raise ValueError(f"Invalid loss details: {row}")
            fields(
                entry,
                row,
                is_loss_set=number(loss[1]),
                loss=number(loss[2]),
                loss_anomaly=number(loss[3]),
            )
        measurements[name] = entry
    return measurements


def _application(header: re.Match[str], rows: list[str]) -> TeApplication:
    app = TeApplication()
    fields(app, header[0], enabled=number(header[3]), router_id=header[4])
    if not rows:
        return app
    if rows[0] != f"Topology Id:{header[1]} Teapp_type:{header[2]}":
        raise ValueError(f"Invalid topology heading: {rows[0]}")
    app["interfaces"] = {}
    if len(rows) == 1:
        return app
    for match, details in sections(rows[1:], _IF):
        name = interface(match[2])
        entries = app["interfaces"]
        check_key(entries, name, match[0])
        entry = TeInterface(handle=match[1])
        for row in details:
            if not read_fields(entry, row, _ATTRS):
                raise ValueError(f"Invalid TE attribute: {row}")
        entries[name] = entry
    return app


def _instance(rows: list[str]) -> TeInstance:
    entry = TeInstance()
    if _PM in rows:
        index = rows.index(_PM)
        entry["performance"] = _measurements(rows[index + 1 :])
        rows = rows[:index]
    if rows:
        for header, block in sections(rows, _APP):
            apps = entry.setdefault("topologies", {}).setdefault(header[1], {})
            check_key(apps, header[2], header[0])
            apps[header[2]] = _application(header, block)
    return entry


@register(OS.CISCO_IOSXE, "show isis teapp")
class ShowIsisTeappParser(
    BaseParser[ShowIsisTeappResult, "ShowIsisTeappResultWithNulls"]
):
    """Parser for 'show isis teapp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisTeappResult:
        """Parse show isis teapp output."""
        tags: dict[str, TeInstance] = {}
        for header, rows in sections(lines(output), TAG):
            check_key(tags, header[1], header[0])
            tags[header[1]] = _instance(rows)
        if not any(tags.values()):
            raise ValueError("Missing TE application information")
        return {"tags": tags}
