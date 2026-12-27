"""VRP member port tables shared by interface and Eth-Trunk reports."""

from typing import TypedDict, cast

from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import columns, insert, port_name


class TrunkPort(TypedDict, total=False):
    """Member state, weight and optional LACP parameters."""

    status: str
    weight: int
    port_type: str
    port_priority: int
    port_number: int
    port_key: int
    port_state: str
    system_priority: int
    system_id: str


PORT_HEADERS = {
    "PortName Status Weight": ("status", "weight"),
    "ActorPortName Status PortType PortPri PortNo PortKey PortState Weight": (
        "status",
        "port_type",
        "port_priority",
        "port_number",
        "port_key",
        "port_state",
        "weight",
    ),
    "ActorPortName SysPri SystemID PortPri PortNo PortKey PortState": (
        "system_priority",
        "system_id",
        "port_priority",
        "port_number",
        "port_key",
        "port_state",
    ),
}


def add_port(ports: dict[str, TrunkPort], heading: str, line: str) -> None:
    """Read one member or partner row, keeping the port state bit string."""
    keys = PORT_HEADERS[" ".join(heading.split())]
    name, *values = line.split()
    if len(values) < len(keys):
        name, *values = columns(line, heading)
    if len(values) != len(keys) or not any(values) or any(" " in v for v in values):
        raise ValueError(f"Invalid trunk member: {line}")
    data: dict[str, str | int] = {}
    for key, value in zip(keys, values, strict=True):
        if not populated(value):
            continue
        if key in ("status", "port_type", "port_state", "system_id"):
            data[key] = value
        elif value.isdecimal():
            data[key] = int(value)
        else:
            raise ValueError(f"Invalid trunk member: {line}")
    insert(ports, port_name(name, line), cast(TrunkPort, data), line)
