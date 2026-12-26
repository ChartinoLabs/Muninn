"""Parse IOS-XE LISP ethernet publication <prefix> output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import CELL, add, blocks
from muninn.parsers.iosxe._lisp_instances import (
    ADDRESS,
    EID_PREFIX,
    INSTANCE,
    IP_ADDRESS,
    PRIORITY_WEIGHT,
    ROUTER_INSTANCE,
    EidPrefix,
    Locator,
    Publisher,
    lisp_lines,
    read_values,
    table_rows,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_publication_prefix import (
        ShowLispEthernetPublicationPrefixResultWithNulls,
    )


class PublishedLocator(TypedDict):
    """Locator advertised by a publisher."""

    priority: NotRequired[int]
    weight: NotRequired[int]
    state: NotRequired[str]
    encap_iid: NotRequired[int]


class PublisherEntry(TypedDict):
    """Publisher metadata and advertised locators."""

    last_published: NotRequired[str]
    ttl: NotRequired[str]
    publisher_epoch: NotRequired[int]
    entry_epoch: NotRequired[int]
    entry_state: NotRequired[str]
    xtr_id: NotRequired[str]
    site_id: NotRequired[str]
    domain_id: NotRequired[str]
    multihoming_id: NotRequired[str]
    locators: NotRequired[dict[Locator, PublishedLocator]]


class PublishedPrefix(TypedDict):
    """Publication lifetime and state of the requested EID prefix."""

    first_published: NotRequired[str]
    last_published: NotRequired[str]
    state: NotRequired[str]
    exported_to: NotRequired[str]
    publishers: NotRequired[dict[Publisher, PublisherEntry]]


class ShowLispEthernetPublicationPrefixResult(TypedDict):
    """Publication details by requested prefix."""

    prefixes: dict[EidPrefix, PublishedPrefix]


_PREFIX_FIELDS = (
    r"First published:\s+(?P<first_published>.+)",
    r"Last published:\s+(?P<last_published>.+)",
    r"State:\s+(?P<state>.+)",
    r"Exported to:\s+(?P<exported_to>.+)",
)
_PUBLISHER = rf"Publisher ({IP_ADDRESS}(?:[:.]\d+)?)(?:, (last published .+))?"
_DETAILS = (
    r"last published (?P<last_published>[^,]+), TTL (?P<ttl>.+)",
    r"publisher epoch (?P<publisher_epoch>[^,]+), entry epoch (?P<entry_epoch>.+)",
    r"entry-state (?P<entry_state>.+)",
    r"xTR-ID (?P<xtr_id>.+)",
    r"site-ID (?P<site_id>.+)",
    r"Domain-ID (?P<domain_id>.+)",
    r"Multihoming-ID (?P<multihoming_id>.+)",
)
_LOCATOR = (
    rf"({ADDRESS})\s+{PRIORITY_WEIGHT}\s+"
    rf"(?P<state>{CELL})(?:\s+(?P<encap_iid>{NUMBER}))?"
)


def _locators(header: str, lines: list[str]) -> dict[str, PublishedLocator]:
    locators: dict[str, PublishedLocator] = {}
    for line in table_rows(header, lines):
        fields: dict[str, object] = {}
        read_values(fields, line, (_LOCATOR,), {"priority", "weight", "encap_iid"})
        add(locators, line.split()[0], cast(PublishedLocator, fields), line)
    return locators


def _publisher(header: re.Match[str], lines: list[str]) -> PublisherEntry:
    fields: dict[str, object] = {}
    if header[2]:
        lines.insert(0, header[2])
    for index, line in enumerate(lines):
        if " ".join(line.split()) == "Locator Pri/Wgt State Encap-IID":
            fields["locators"] = _locators(line, lines[index + 1 :])
            break
        read_values(fields, line, _DETAILS, {"publisher_epoch", "entry_epoch"})
    return cast(PublisherEntry, fields)


def _prefix(lines: list[str]) -> PublishedPrefix:
    fields: dict[str, object] = {}
    publishers: dict[str, PublisherEntry] = {}
    for index, line in enumerate(lines):
        if line.startswith("Publisher "):
            for header, body in blocks(lines[index:], _PUBLISHER):
                add(publishers, header[1], _publisher(header, body), header[0])
            fields["publishers"] = publishers
            break
        read_values(fields, line, _PREFIX_FIELDS, set())
    return cast(PublishedPrefix, fields)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} ethernet publication {EID_PREFIX}",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet publication <eid-prefix>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?:vrf )?(?P<locator_table>[^|\s]+) {INSTANCE}"
    rf" ethernet publication {EID_PREFIX}",
    doc_template=(
        "show lisp locator-table [vrf] <locator-table>"
        " instance-id <instance-id> ethernet publication <eid-prefix>"
    ),
)
class ShowLispEthernetPublicationPrefixParser(
    BaseParser[
        ShowLispEthernetPublicationPrefixResult,
        "ShowLispEthernetPublicationPrefixResultWithNulls",
    ]
):
    """Parse LISP ethernet publication <prefix> reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispEthernetPublicationPrefixResult:
        """Preserve each publisher endpoint, including its port."""
        lines = lisp_lines(output)
        if lines[:2] != ["LISP Publication Information", "Requested EID-prefix:"]:
            raise ValueError(f"Invalid LISP publication heading: {lines[:2]}")
        result = ShowLispEthernetPublicationPrefixResult(prefixes={})
        for header, body in blocks(lines[2:], rf"EID-prefix: ({ADDRESS}/\d+)"):
            add(result["prefixes"], header[1], _prefix(body), header[0])
        if not result["prefixes"]:
            raise ValueError("Missing requested EID-prefix")
        return result
