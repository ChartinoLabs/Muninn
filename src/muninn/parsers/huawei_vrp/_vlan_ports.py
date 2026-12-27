"""Port memberships shared by the full and brief VRP VLAN tables."""

import re
from typing import Annotated

from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import insert, port_name
from muninn.schema import InterfaceName, SchemaDoc

TagMode = Annotated[str, SchemaDoc("Printed membership type, such as TG or UT.")]
Ports = dict[TagMode, dict[InterfaceName, str]]


def memberships(rows: list[str]) -> Ports:
    """Carry the tag mode over wrapped port lists until a new mode appears."""
    ports: Ports = {}
    mode = ""
    for row in rows:
        if match := re.fullmatch(r"(\w+):\s*(.+)", row):
            mode, row = match.groups()
        if not mode:
            raise ValueError(f"Missing VLAN port mode: {row}")
        for item in row.split():
            port = re.fullmatch(r"(.+)\(([^()]+)\)", item)
            if not port or not populated(port[2]):
                raise ValueError(f"Invalid VLAN port: {row}")
            name = port_name(port[1], row)
            insert(ports.setdefault(mode, {}), name, port[2], row)
    return ports
