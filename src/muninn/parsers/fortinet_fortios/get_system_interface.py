"""Parse Fortinet FortiOS 'get system interface' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    number,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_system_interface import (
        GetSystemInterfaceResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """Interface settings and reported status."""

    heading: str
    mode: str
    management_ip: str
    management_netmask: str
    ip: str
    netmask: str
    status: str
    netbios_forward: str
    type: str
    ring_rx: int
    ring_tx: int
    netflow_sampler: str
    sflow_sampler: str
    scan_botnet_connections: str
    src_check: str
    explicit_web_proxy: str
    explicit_ftp_proxy: str
    proxy_captive_portal: str
    switch_controller_feature: str
    mtu_override: str
    wccp: str
    drop_overlapped_fragment: str
    drop_fragment: str


class GetSystemInterfaceResult(TypedDict):
    """Interface settings by reported name."""

    interfaces: dict[InterfaceName, Interface]


_FIELD = re.compile(r"(\S+):(?=\s|$)(.*?)(?=\s+\S+:(?:\s|$)|$)")


def _settings(row: str) -> tuple[str, Interface]:
    fields: dict[str, str] = {}
    for match in _FIELD.finditer(row):
        key, value = match.groups()
        insert(fields, key.replace("-", "_"), value.strip(), row)
    if not row.startswith("name:") or "name" not in fields or "type" not in fields:
        raise ValueError(f"Missing interface name or type: {row}")
    name = fields.pop("name")
    entry = Interface()
    for key, value in fields.items():
        if key not in Interface.__annotations__ or key in {
            "heading",
            "netmask",
            "management_netmask",
        }:
            raise ValueError(f"Unknown interface setting: {row}")
        if not populated(value):
            continue
        if key in {"ip", "management_ip"}:
            if not (ip := re.fullmatch(rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})", value)):
                raise ValueError(f"Invalid interface address: {row}")
            cast(dict, entry)[key] = ip[1]
            cast(dict, entry)[key.replace("ip", "netmask")] = ip[2]
        elif len(value.split()) != 1:
            raise ValueError(f"Malformed interface setting: {row}")
        elif key in {"ring_rx", "ring_tx"}:
            cast(dict, entry)[key] = number(value, row)
        else:
            cast(dict, entry)[key] = value
    return name, entry


@register(OS.FORTINET_FORTIOS, "get system interface")
class GetSystemInterfaceParser(
    BaseParser[GetSystemInterfaceResult, "GetSystemInterfaceResultWithNulls"]
):
    """Parse 'get system interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> GetSystemInterfaceResult:
        """Read each interface and the settings present on its summary line."""
        # Wrapped settings continue with the next label.
        output = re.sub(r"\r?\n[ \t]+(?!name:)(?=[\w-]+:)", " ", output)
        rows = lines(output)
        if not rows:
            raise ValueError("Missing interface blocks")
        result = GetSystemInterfaceResult(interfaces={})
        pairs = iter(rows)
        for heading in pairs:
            row = next(pairs, "")
            label = match_row(r"== \[ (.+) \]", heading)[1]
            if not row:
                raise ValueError(f"Incomplete interface block: {heading}")
            name, entry = _settings(row)
            # The bracketed label can differ from the name in the data row.
            if label != name:
                entry["heading"] = label
            insert(result["interfaces"], name, entry, row)
        return result
