"""Parser for 'show nat64 translations' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    IPV6_ADDRESS,
    MISSING,
    NUMBER,
    continuation,
    insert,
    missing,
    numbers,
    table_lines,
)
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_translations import (
        ShowNat64TranslationsResultWithNulls,
    )


OriginalIPv6 = Annotated[str, SchemaDoc("Original IPv6 address.")]
OriginalIPv4 = Annotated[str, SchemaDoc("Original IPv4 address.")]
Protocol = Annotated[str, SchemaDoc("Protocol as printed in the Proto column.")]
IPv6Port = Annotated[str, SchemaDoc("Original IPv6 port or ICMP identifier.")]
IPv4Port = Annotated[str, SchemaDoc("Original IPv4 port or ICMP identifier.")]


class Translation(TypedDict):
    """Translated endpoints and any verbose details for a binding or session."""

    translated_ipv4: str
    translated_ipv4_port: NotRequired[int]
    translated_ipv6: NotRequired[str]
    translated_ipv6_port: NotRequired[int]
    created: NotRequired[str]
    last_used: NotRequired[str]
    timeout: NotRequired[int | str]
    left: NotRequired[str]
    use_count: NotRequired[int]
    id: NotRequired[int]
    parent_id_src: NotRequired[int]
    parent_id_dst: NotRequired[int]
    config_id: NotRequired[int]


class IPv6Translations(TypedDict):
    """Address bindings, port bindings, and sessions for an IPv6 endpoint."""

    address_binding: NotRequired[Translation]
    port_bindings: NotRequired[dict[Protocol, dict[IPv6Port, Translation]]]
    sessions: NotRequired[
        dict[Protocol, dict[IPv6Port, dict[OriginalIPv4, dict[IPv4Port, Translation]]]]
    ]


class ShowNat64TranslationsResult(TypedDict):
    """Translations keyed by the original IPv6 address."""

    translations: dict[OriginalIPv6, IPv6Translations]
    total_translations: NotRequired[int]


# The columns wrap by address family. Both IPv4 addresses are on the left.
_FIRST = re.compile(
    rf"(\S+)\s+(?:{MISSING}\s+{MISSING}|({IPV4_ADDRESS}):(\d+)\s+\[({IPV6_ADDRESS})\]:({NUMBER}))"
)
_SECOND = re.compile(
    rf"({IPV4_ADDRESS})(?::({NUMBER})\s+\[({IPV6_ADDRESS})\]:(\d+)|\s+({IPV6_ADDRESS}))"
)
_TOTAL = re.compile(rf"Total number of translations:\s*({NUMBER})")
_DETAILS = (
    re.compile(r"created:\s*(?P<created>[^,]+),\s*last-used:\s*(?P<last_used>[^,]+),?"),
    re.compile(
        rf"timeout:\s*(?P<timeout>{MISSING}|[^,\s]+),\s*left\s+(?P<left>{MISSING}|[^,\s]+),"
    ),
    re.compile(
        rf"use_count:\s*(?P<use_count>{NUMBER}),\s*id:\s*(?P<id>{NUMBER}),\s*"
        rf"parent-id\(src/dst\):\s*(?P<parent_id_src>{NUMBER})/(?P<parent_id_dst>{NUMBER})"
    ),
    re.compile(
        rf"use_count:\s*(?P<use_count>{NUMBER}),\s*config-id:\s*(?P<config_id>{NUMBER})"
    ),
)


def _add_detail(entry: Translation, line: str) -> None:
    fields = cast(dict, entry)
    for pattern in _DETAILS:
        if match := pattern.fullmatch(line):
            for key, value in match.groupdict().items():
                if missing(value):
                    continue
                if key in {"created", "last_used", "left"} or not value.isdecimal():
                    insert(fields, key, value, line)
                else:
                    insert(fields, key, int(value), line)
            return
    raise ValueError(f"Unexpected NAT64 translation detail: {line}")


def _add_translation(
    translations: dict[str, IPv6Translations],
    first: re.Match[str],
    second: re.Match[str],
) -> Translation:
    protocol, ipv4, port4, translated6, translated_port6 = first.groups()
    translated4, translated_port4, ipv6, port6, bare_ipv6 = second.groups()
    row = f"{first[0]} / {second[0]}"
    target = translations.setdefault(ipv6 or bare_ipv6, {})
    entry = Translation(
        translated_ipv4=translated4,
        **numbers(
            translated_ipv4_port=translated_port4, translated_ipv6_port=translated_port6
        ),
    )
    if missing(protocol) and not ipv4 and bare_ipv6:
        if "address_binding" in target:
            raise ValueError(f"Duplicate NAT64 binding: {row}")
        target["address_binding"] = entry
    elif missing(protocol) or not port6:
        raise ValueError(f"Inconsistent NAT64 endpoints: {row}")
    elif ipv4:
        entry["translated_ipv6"] = translated6
        sessions = target.setdefault("sessions", {}).setdefault(protocol, {})
        ports = sessions.setdefault(port6, {}).setdefault(ipv4, {})
        insert(ports, port4, entry, row)
    else:
        bindings = target.setdefault("port_bindings", {}).setdefault(protocol, {})
        insert(bindings, port6, entry, row)
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show nat64 translations v6 translated (?P<address>{IPV4_ADDRESS})",
    doc_template="show nat64 translations v6 translated <address>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show nat64 translations v4 original (?P<address>{IPV4_ADDRESS})",
    doc_template="show nat64 translations v4 original <address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 translations protocol (?P<protocol>tcp)",
    doc_template="show nat64 translations protocol <protocol>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 translations entry-type bind (?P<bind_type>[^\s|]+)",
    doc_template="show nat64 translations entry-type bind <bind-type>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 translations (?P<port_type>(?!vrf )[^\s|]+) (?P<port>\d+)",
    doc_template="show nat64 translations <port-type> <port>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 translations (?P<ip_type>ipv[46]) "
    r"(?P<address_type>[^\s|]+) (?P<address>[^\s|]+)",
    doc_template="show nat64 translations <ip-type> <address-type> <address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 translations time created (?P<timestamp>[^|]+)",
    doc_template="show nat64 translations time created <timestamp>",
)
@register(OS.CISCO_IOSXE, "show nat64 translations entry-type session")
@register(OS.CISCO_IOSXE, "show nat64 translations verbose")
@register(
    OS.CISCO_IOSXE,
    r"show nat64 translations vrf (?P<vrf>[^\s|]+)",
    doc_template="show nat64 translations vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show nat64 translations")
class ShowNat64TranslationsParser(
    BaseParser[ShowNat64TranslationsResult, "ShowNat64TranslationsResultWithNulls"]
):
    """Parse 'show nat64 translations' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64TranslationsResult:
        """Read two-line translations and attach verbose details to each entry."""
        lines = table_lines(
            output,
            "Proto Original IPv4 Translated IPv4",
            "Translated IPv6 Original IPv6",
        )
        translations: dict[str, IPv6Translations] = {}
        entry = None
        total = None
        for line in lines:
            if total is not None:
                raise ValueError(f"Unexpected row after total: {line}")
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if match := _TOTAL.fullmatch(line):
                total = match[1]
            elif match := _FIRST.fullmatch(line):
                entry = _add_translation(
                    translations, match, continuation(lines, line, _SECOND)
                )
            elif entry is not None:
                _add_detail(entry, line)
            else:
                raise ValueError(f"Unexpected NAT64 translation: {line}")
        if total is None:
            raise ValueError("Missing total number of NAT64 translations")
        return ShowNat64TranslationsResult(
            translations=translations, **numbers(total_translations=total)
        )
