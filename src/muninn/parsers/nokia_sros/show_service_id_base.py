"""Parser for 'show service id <id> base' on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import (
    MtuFields,
    add_entry,
    reported,
    set_mtus,
    table_columns,
    table_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_service_id_base import (
        ShowServiceIdBaseResultWithNulls,
    )


PointId = Annotated[str, SchemaDoc("Identifier printed in the SAP or SDP row.")]


class ServicePoint(MtuFields):
    """Service access or destination point."""

    type: str
    admin_state: str
    oper_state: str
    far_end: NotRequired[str]
    far_end_code: NotRequired[str]


class ShowServiceIdBaseResult(TypedDict):
    """Service basic information and access and destination points."""

    service_id: str
    vpn_id: NotRequired[str]
    service_type: NotRequired[str]
    name: NotRequired[str]
    description: NotRequired[str]
    customer_id: NotRequired[str]
    last_status_change: NotRequired[str]
    last_mgmt_change: NotRequired[str]
    admin_state: NotRequired[str]
    oper_state: NotRequired[str]
    mtu: NotRequired[int]
    default_mesh_vc_id: NotRequired[str]
    sap_count: NotRequired[int]
    sdp_bind_count: NotRequired[int]
    send_flush_on_fail: NotRequired[str]
    host_conn_verify: NotRequired[str]
    propagate_mac_flush: NotRequired[str]
    per_svc_hashing: NotRequired[str]
    allow_ip_intf_bind: NotRequired[str]
    default_gateway_ip: NotRequired[str]
    default_gateway_mac: NotRequired[str]
    temp_flood_time: NotRequired[str]
    temp_flood: NotRequired[str]
    temp_flood_change_count: NotRequired[int]
    points: NotRequired[dict[PointId, ServicePoint]]


_FIELDS = {
    "Service Id": "service_id",
    "Vpn Id": "vpn_id",
    "Service Type": "service_type",
    "Name": "name",
    "Description": "description",
    "Customer Id": "customer_id",
    "Last Status Change": "last_status_change",
    "Last Mgmt Change": "last_mgmt_change",
    "Admin State": "admin_state",
    "Oper State": "oper_state",
    "MTU": "mtu",
    "Def. Mesh VC Id": "default_mesh_vc_id",
    "SAP Count": "sap_count",
    "SDP Bind Count": "sdp_bind_count",
    "Snd Flush on Fail": "send_flush_on_fail",
    "Host Conn Verify": "host_conn_verify",
    "Propagate MacFlush": "propagate_mac_flush",
    "Per Svc Hashing": "per_svc_hashing",
    "Allow IP Intf Bind": "allow_ip_intf_bind",
    "Def. Gateway IP": "default_gateway_ip",
    "Def. Gateway MAC": "default_gateway_mac",
    "Temp Flood Time": "temp_flood_time",
    "Temp Flood": "temp_flood",
    "Temp Flood Chg Cnt": "temp_flood_change_count",
}
_NUMERIC = {"mtu", "sap_count", "sdp_bind_count", "temp_flood_change_count"}
_SECOND_COLUMN = re.compile(r"\s{2,}(?=[A-Za-z][A-Za-z. ]*:(?:\s|$))")
_POINT = re.compile(r"((?:sap|sdp):\S+)\s+(?:(\S+)\((\S+)\)\s+)?")


def _read_fields(fields: dict[str, object], line: str) -> None:
    # Free-form text can contain colons and runs of spaces.
    columns = (
        [line]
        if line.startswith(("Name ", "Description "))
        else _SECOND_COLUMN.split(line)
    )
    for column in columns:
        label, sep, value = column.partition(":")
        field = _FIELDS.get(label.strip())
        if not sep or field is None or field in fields:
            raise ValueError(f"Invalid or duplicate service field: {line}")
        value = value.strip()
        if not reported(value):
            fields[field] = None
            continue
        if field in _NUMERIC and not value.isdecimal():
            raise ValueError(f"Invalid numeric service field: {line}")
        fields[field] = int(value) if field in _NUMERIC else value


def _read_point(points: dict[str, ServicePoint], line: str) -> None:
    match = _POINT.match(line)
    if not match:
        raise ValueError(f"Invalid service point: {line}")
    key, code, far_end = match.groups()
    kind, adm_mtu, opr_mtu, admin, oper = table_columns(
        line, (41, 54, 62, 70, 75), match.end()
    )
    if not all((kind, admin, oper)):
        raise ValueError(f"Invalid service point: {line}")
    entry = ServicePoint(type=kind, admin_state=admin, oper_state=oper)
    if code:
        entry["far_end_code"] = code
        if reported(far_end):
            entry["far_end"] = far_end
    set_mtus(entry, adm_mtu, opr_mtu, line)
    add_entry(points, key, entry, line)


@register(
    OS.NOKIA_SROS,
    r"show service id (?P<id>\d+) base",
    doc_template="show service id <id> base",
)
class ShowServiceIdBaseParser(
    BaseParser[ShowServiceIdBaseResult, "ShowServiceIdBaseResultWithNulls"]
):
    """Parse service settings and the access and destination point table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowServiceIdBaseResult:
        """Parse 'show service id <id> base' output."""
        fields: dict[str, object] = {}
        points: dict[str, ServicePoint] | None = None
        for line in table_lines(
            output, "Service Basic Information", "Identifier Type AdmMTU OprMTU Adm Opr"
        ):
            if line == "Service Access & Destination Points" and points is None:
                points = {}
                fields["points"] = points
            elif points is None:
                _read_fields(fields, line)
            else:
                _read_point(points, line)
        fields = {key: value for key, value in fields.items() if value is not None}
        if "service_id" not in fields:
            raise ValueError("Missing service ID")
        return cast(ShowServiceIdBaseResult, fields)
