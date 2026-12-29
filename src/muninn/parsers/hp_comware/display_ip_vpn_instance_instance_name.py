"""Parse HP Comware 'display ip vpn-instance <instance-name>' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    blocks,
    insert,
    lines,
    number,
    port,
)
from muninn.registry import register
from muninn.schema import AddressFamily, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_ip_vpn_instance_instance_name import (
        DisplayIpVpnInstanceInstanceNameResultWithNulls,
    )


class Policies(TypedDict, total=False):
    """Targets and route policy settings at the printed scope."""

    export_vpn_targets: list[str]
    import_vpn_targets: list[str]
    import_route_policy: str
    export_route_policy: str
    tunnel_policy: str
    maximum_routes_limit: int


class Instance(Policies, total=False):
    """Instance settings, interfaces, and address families."""

    index: int
    id: int
    create_time: str
    up_time: str
    rd: str
    description: str
    interfaces: list[str]
    address_families: dict[AddressFamily, Policies]


class DisplayIpVpnInstanceInstanceNameResult(TypedDict):
    """Details by VPN instance name."""

    vpn_instances: dict[VrfName, Instance]


_HEADER = re.compile(r"VPN-Instance Name and (Index|ID)\s*:\s*([^,]+),\s*(\S+)")
_LABELS = {
    "Route Distinguisher": "rd",
    "Create time": "create_time",
    "Up time": "up_time",
    "Interfaces": "interfaces",
    "Description": "description",
    "Export VPN Targets": "export_vpn_targets",
    "Import VPN Targets": "import_vpn_targets",
    "Import Route Policy": "import_route_policy",
    "Export Route Policy": "export_route_policy",
    "Tunnel Policy": "tunnel_policy",
    "Maximum Routes Limit": "maximum_routes_limit",
}


_TARGET = re.compile(r"[^:\s]+:[^:\s]+")
_TARGETS = re.compile(r"(?:IPv6 )?(?:Export|Import) VPN Targets\s*:")


def _unwrap(rows: list[str]) -> list[str]:
    fields: list[str] = []
    for row in rows:
        if fields and (
            (fields[-1].startswith("Interfaces") and fields[-1].endswith(","))
            or (
                _TARGETS.match(fields[-1])
                and (not populated(row) or all(map(_TARGET.fullmatch, row.split())))
            )
        ):
            fields[-1] += " " + row
        else:
            fields.append(row)
    return fields


def _field(entry: dict, label: str, value: str, row: str) -> None:
    key = _LABELS.get(label)
    if not key:
        raise ValueError(f"Invalid VPN field: {row}")
    if not populated(value):
        return
    if key == "interfaces":
        insert(entry, key, [port(name.strip(), row) for name in value.split(",")], row)
    elif key.endswith("_targets"):
        targets = value.split()
        if not all(map(_TARGET.fullmatch, targets)):
            raise ValueError(f"Invalid VPN targets: {row}")
        insert(entry, key, targets, row)
    elif key == "maximum_routes_limit":
        insert(entry, key, number(value, row), row)
    else:
        insert(entry, key, value, row)


def _instance(header: re.Match[str], rows: list[str]) -> Instance:
    entry: dict = {}
    if populated(header[3]):
        entry[header[1].lower()] = number(header[3], header[0])
    section = entry
    for row in _unwrap(rows):
        if family := re.fullmatch(r"Address-family (\S+):", row):
            section = {}
            insert(entry.setdefault("address_families", {}), family[1], section, row)
            continue
        label, sep, value = row.partition(":")
        if not sep:
            raise ValueError(f"Invalid VPN row: {row}")
        target = section
        if label.startswith("IPv6 "):
            target = entry.setdefault("address_families", {}).setdefault("IPv6", {})
            label = label.removeprefix("IPv6 ")
        if (
            target is not entry
            and _LABELS.get(label.strip()) not in Policies.__annotations__
        ):
            raise ValueError(f"Invalid address family field: {row}")
        _field(target, label.strip(), value.strip(), row)
    return cast(Instance, entry)


@register(
    OS.HP_COMWARE,
    r"display ip vpn-instance (?P<instance_name>[^\s|]+)",
    doc_template="display ip vpn-instance <instance-name>",
)
class DisplayIpVpnInstanceInstanceNameParser(
    BaseParser[
        DisplayIpVpnInstanceInstanceNameResult,
        "DisplayIpVpnInstanceInstanceNameResultWithNulls",
    ]
):
    """Parse 'display ip vpn-instance <instance-name>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF, ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> DisplayIpVpnInstanceInstanceNameResult:
        """Parse the output of 'display ip vpn-instance <instance-name>'."""
        instances: dict[str, Instance] = {}
        for header, rows in blocks(lines(output), _HEADER):
            insert(instances, header[2], _instance(header, rows), header[0])
        return {"vpn_instances": instances}
