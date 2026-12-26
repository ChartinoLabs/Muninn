"""Parse Cisco ASA ``show crypto ipsec sa``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import add, blocks
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_crypto_ipsec_sa import (
        ShowCryptoIpsecSaResultWithNulls,
    )


Spi = Annotated[str, SchemaDoc("Hexadecimal ESP SPI.")]
CounterName = Annotated[
    str, SchemaDoc("Printed IPsec counter label without the leading #.")
]
LocalIdentity = Annotated[
    str, SchemaDoc("Local selector in address/mask/protocol/port order.")
]
RemoteIdentity = Annotated[
    str, SchemaDoc("Remote selector in address/mask/protocol/port order.")
]
MapTag = Annotated[str, SchemaDoc("Crypto map tag.")]


class EspAssociation(TypedDict, total=False):
    """One inbound or outbound ESP association."""

    spi_decimal: int
    state: str
    transform: str
    settings: list[str]
    slot: str
    conn_id: str
    crypto_map: str
    remaining_key_lifetime_kb: int
    remaining_key_lifetime_seconds: int
    iv_size_bytes: int
    replay_detection_support: str
    anti_replay_bitmap: list[str]


class Selector(TypedDict):
    """Traffic selected by the map and address identities."""

    local_address: str
    access_list: NotRequired[str]
    current_peer: NotRequired[str]
    dynamic_allocated_peer_ip: NotRequired[str]
    counters: NotRequired[dict[CounterName, int]]
    local_crypto_endpt: NotRequired[str]
    remote_crypto_endpt: NotRequired[str]
    path_mtu: NotRequired[int]
    ipsec_overhead: NotRequired[str]
    media_mtu: NotRequired[int]
    pmtu_time_remaining_seconds: NotRequired[int]
    df_policy: NotRequired[str]
    icmp_error_validation: NotRequired[str]
    tfc_packets: NotRequired[str]
    current_outbound_spi: NotRequired[str]
    current_inbound_spi: NotRequired[str]
    inbound_esp_sas: NotRequired[dict[Spi, EspAssociation]]
    outbound_esp_sas: NotRequired[dict[Spi, EspAssociation]]


SelectorTable = dict[LocalIdentity, dict[RemoteIdentity, Selector]]


class CryptoMap(TypedDict, total=False):
    """Each numbered map entry has its own selectors. Some maps omit the sequence."""

    sequences: dict[SequenceNumber, SelectorTable]
    selectors: SelectorTable


class ShowCryptoIpsecSaResult(TypedDict):
    """IPsec associations by interface, crypto map, and selector pair."""

    interfaces: dict[InterfaceName, dict[MapTag, CryptoMap]]


_MAP = r"Crypto map tag: (\S+),(?: seq num: (\d+),)? local addr: (\S+)"
_DIRECTION = r"(inbound|outbound) esp sas:"
_SPI = r"spi: (0x[\da-fA-F]+) \((\d+)\)"
_MAP_FIELDS = (
    (r"access-list (\S+ .+)", ("access_list",)),
    (r"local ident \(addr/mask/prot/port\): \((\S+/\S+/\S+/\S+)\)", ("local_ident",)),
    (r"remote ident \(addr/mask/prot/port\): \((\S+/\S+/\S+/\S+)\)", ("remote_ident",)),
    (r"current_peer: (\S+)", ("current_peer",)),
    (r"dynamic allocated peer ip: (\S+)", ("dynamic_allocated_peer_ip",)),
    (
        r"local crypto endpt\.: (\S+), remote crypto endpt\.: (\S+)",
        ("local_crypto_endpt", "remote_crypto_endpt"),
    ),
    (
        rf"path mtu ({NUMBER}), ipsec overhead (\S+), media mtu ({NUMBER})",
        ("path_mtu", "ipsec_overhead", "media_mtu"),
    ),
    (
        rf"PMTU time remaining \(sec\): ({NUMBER}), DF policy: (.+)",
        ("pmtu_time_remaining_seconds", "df_policy"),
    ),
    (
        r"ICMP error validation: ([^,]+), TFC packets: (.+)",
        ("icmp_error_validation", "tfc_packets"),
    ),
    (r"current outbound spi\s*: (\S+)", ("current_outbound_spi",)),
    (r"current inbound spi\s*: (\S+)", ("current_inbound_spi",)),
)
_ESP_FIELDS = (
    (r"SA State: (.+)", ("state",)),
    (r"transform: (.+)", ("transform",)),
    (
        r"slot: (\S+), conn_id: (\S+), crypto-map: (\S+)",
        ("slot", "conn_id", "crypto_map"),
    ),
    (
        rf"sa timing: remaining key lifetime \(sec\): ({NUMBER})",
        ("remaining_key_lifetime_seconds",),
    ),
    (
        rf"sa timing: remaining key lifetime \(kB/sec\): \(({NUMBER})/({NUMBER})\)",
        ("remaining_key_lifetime_kb", "remaining_key_lifetime_seconds"),
    ),
    (rf"IV size: ({NUMBER}) bytes", ("iv_size_bytes",)),
    (r"replay detection support: (.+)", ("replay_detection_support",)),
)
_NUMBERS = {
    "path_mtu",
    "media_mtu",
    "pmtu_time_remaining_seconds",
    "remaining_key_lifetime_seconds",
    "remaining_key_lifetime_kb",
    "iv_size_bytes",
}


def _field(
    entry: dict, line: str, patterns: tuple[tuple[str, tuple[str, ...]], ...]
) -> None:
    for pattern, keys in patterns:
        if m := re.fullmatch(pattern, line):
            for key, value in zip(keys, m.groups(), strict=True):
                if not is_unset(value):
                    add(entry, key, int(value) if key in _NUMBERS else value, line)
            return
    raise ValueError(f"Invalid IPsec field: {line}")


def _esp(spi: re.Match[str], rows: list[str]) -> EspAssociation:
    entry: dict = {"spi_decimal": int(spi[2])}
    lines = iter(rows)
    for line in lines:
        if m := re.fullmatch(r"in use settings =\{([^{}]+)\}", line):
            add(
                entry,
                "settings",
                [s.strip() for s in m[1].split(",") if s.strip()],
                line,
            )
        elif line == "Anti replay bitmap:":
            bitmap = next(lines, "")
            if not re.fullmatch(r"0x[\da-fA-F]+\s+0x[\da-fA-F]+", bitmap):
                raise ValueError(f"Invalid bitmap: {line} {bitmap}")
            add(entry, "anti_replay_bitmap", bitmap.split(), line)
        else:
            _field(entry, line, _ESP_FIELDS)
    return cast(EspAssociation, entry)


def _counter_row(entry: dict, line: str) -> None:
    for part in line.split(", "):
        if not (m := re.fullmatch(rf"#([^,:]+):\s*({NUMBER})", part)):
            raise ValueError(f"Invalid IPsec counter: {line}")
        if not is_unset(m[2]):
            add(entry.setdefault("counters", {}), m[1], int(m[2]), line)


def _selector(table: SelectorTable, header: re.Match[str], rows: list[str]) -> None:
    entry: dict = {"local_address": header[3]}
    start = next(
        (i for i, row in enumerate(rows) if re.fullmatch(_DIRECTION, row)), len(rows)
    )
    for line in rows[:start]:
        if line.startswith("#"):
            _counter_row(entry, line)
        else:
            _field(entry, line, _MAP_FIELDS)
    if not {"local_ident", "remote_ident"} <= entry.keys():
        raise ValueError(f"Missing identities: {header[0]}")
    for direction, body in blocks(rows[start:], _DIRECTION):
        sas: dict[str, EspAssociation] = {}
        for spi, lines in blocks(body, _SPI):
            add(sas, spi[1], _esp(spi, lines), spi[0])
        add(entry, direction[1] + "_esp_sas", sas, direction[0])
    remote = table.setdefault(entry.pop("local_ident"), {})
    add(remote, entry.pop("remote_ident"), cast(Selector, entry), header[0])


@register(OS.CISCO_ASA, "show crypto ipsec sa")
class ShowCryptoIpsecSaParser(
    BaseParser[ShowCryptoIpsecSaResult, "ShowCryptoIpsecSaResultWithNulls"]
):
    """Parser for Cisco ASA ``show crypto ipsec sa``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIpsecSaResult:
        """Parse ``show crypto ipsec sa`` CLI output."""
        result = ShowCryptoIpsecSaResult(interfaces={})
        for interface, body in blocks(cli_lines(output), r"interface: (\S+)"):
            name = canonical_interface_name(interface[1], os=cls.os)
            maps = result["interfaces"].setdefault(name, {})
            if not body:
                raise ValueError(f"Missing crypto maps: {interface[0]}")
            for header, rows in blocks(body, _MAP):
                crypto_map = maps.setdefault(header[1], CryptoMap())
                if header[2]:
                    table = crypto_map.setdefault("sequences", {}).setdefault(
                        header[2], {}
                    )
                else:
                    table = crypto_map.setdefault("selectors", {})
                _selector(table, header, rows)
        if not result["interfaces"]:
            raise ValueError("No IPsec interfaces")
        return result
