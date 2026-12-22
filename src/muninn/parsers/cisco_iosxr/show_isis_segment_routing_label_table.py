"""Parser for 'show isis segment-routing label table' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_segment_routing_label_table import (
        ShowIsisSegmentRoutingLabelTableResultWithNulls,
    )

InstanceId = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
Label = Annotated[str, SchemaDoc("Local MPLS label.")]
Algorithm = Annotated[str, SchemaDoc("Routing algorithm, such as `SPF`.")]


class IsisSegmentRoutingLabelEntry(TypedDict):
    """Schema for a single IS-IS segment-routing label table entry.

    Attributes:
        prefix: IP prefix associated with the label (e.g., ``198.51.100.1/32``).
        algorithm: Routing algorithm on newer versions of IOS-XR.
        interface: Interface name if the prefix is locally connected.
            Omitted when not present.
    """

    prefix: str
    interface: NotRequired[str]
    algorithm: NotRequired[str]


class ShowIsisSegmentRoutingLabelTableResult(TypedDict):
    """Schema for 'show isis segment-routing label table' parsed output.

    Top-level keys are IS-IS instance IDs. Each instance maps to a dict
    of label entries keyed by label number (as string).
    """

    instances: dict[InstanceId, dict[Label, IsisSegmentRoutingLabelEntry]]
    # Algorithm tables also expose the set of prefixes without local labels.
    prefixes: NotRequired[dict[InstanceId, dict[Algorithm, list[str]]]]
    local_interfaces: NotRequired[
        dict[InstanceId, dict[Algorithm, dict[Prefix, list[str]]]]
    ]


# Instance header: "IS-IS <instance> IS Label Table"
_INSTANCE_HEADER_PATTERN = re.compile(
    r"^IS-IS\s+(?P<instance>\S+)\s+(?:IPv[46]\s+Unicast\s+)?IS\s+Label\s+Table\s*$"
)

# Column header line
_COLUMN_HEADER_PATTERN = re.compile(r"^Label\s+Prefix\s+Interface\s*$")

# Timestamp line (e.g., "Tue Jul  7 22:59:43.037 EDT")
_TIMESTAMP_PATTERN = re.compile(r"^[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+")

# Label entry: "<label>  <prefix>  [<interface>]"
_LABEL_ENTRY_PATTERN = re.compile(
    r"^(?P<label>\d+)\s+(?P<prefix>\S+)"
    r"(?:\s+(?P<interface>\S+))?\s*$"
)


def _is_skippable(line: str) -> bool:
    """Return True if the line is a header, separator, or timestamp."""
    if _TIMESTAMP_PATTERN.match(line):
        return True
    if _COLUMN_HEADER_PATTERN.match(line):
        return True
    return bool(SEPARATOR_DASH_SPACE_RE.match(line))


def _build_entry(match: re.Match[str]) -> IsisSegmentRoutingLabelEntry:
    """Build a label entry dict from a regex match."""
    entry: IsisSegmentRoutingLabelEntry = {"prefix": match.group("prefix")}
    interface_raw = match.group("interface")
    if interface_raw is not None:
        entry["interface"] = canonical_interface_name(interface_raw, os=OS.CISCO_IOSXR)
    return entry


@register(OS.CISCO_IOSXR, "show isis segment-routing label table")
class ShowIsisSegmentRoutingLabelTableParser(
    BaseParser[
        "ShowIsisSegmentRoutingLabelTableResult",
        "ShowIsisSegmentRoutingLabelTableResultWithNulls",
    ],
):
    """Parser for 'show isis segment-routing label table' command on IOS-XR.

    Parses the IS-IS segment-routing label table showing MPLS labels
    allocated for prefix SIDs. Entries are grouped by IS-IS instance
    and keyed by label number.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ISIS,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> "ShowIsisSegmentRoutingLabelTableResult":
        """Parse 'show isis segment-routing label table' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed label table data grouped by IS-IS instance,
            with entries keyed by label number.

        Raises:
            ValueError: If no label table entries found in output.
        """
        instances: dict[str, dict[str, IsisSegmentRoutingLabelEntry]] = {}
        current_instance: str | None = None

        algorithms = False
        for line in output.splitlines():
            stripped = line.strip()
            if _is_skippable(stripped):
                continue

            instance_match = _INSTANCE_HEADER_PATTERN.match(stripped)
            if instance_match:
                current_instance = instance_match.group("instance")
                algorithms = False
                instances.setdefault(current_instance, {})
                continue

            if stripped.startswith("Label") and "Algorithm" in stripped:
                algorithms = True
                continue
            entry_match = _LABEL_ENTRY_PATTERN.match(stripped)
            if algorithms:
                entry_match = re.fullmatch(
                    r"(?P<label>\d+)\s+(?P<prefix>\S+)\s+(?P<algorithm>\S+)(?:\s+(?P<interface>\S+))?",
                    stripped,
                )
            if current_instance is not None and entry_match:
                label = entry_match.group("label")
                entry = _build_entry(entry_match)
                if label in instances[current_instance]:
                    msg = f"Duplicate label {label} for {current_instance}"
                    raise ValueError(msg)
                instances[current_instance][label] = entry
                if algorithms:
                    entry["algorithm"] = entry_match["algorithm"]

        if not any(instances.values()):
            msg = "No IS-IS segment-routing label table entries found in output"
            raise ValueError(msg)

        return _index_prefixes(instances)


def _index_prefixes(
    instances: dict[str, dict[str, IsisSegmentRoutingLabelEntry]],
) -> ShowIsisSegmentRoutingLabelTableResult:
    """Group algorithm rows independently of device-assigned label values."""
    groups: dict[str, dict[str, set[str]]] = {}
    local: dict[str, dict[str, dict[str, list[str]]]] = {}
    for current_instance, rows in instances.items():
        for entry in rows.values():
            if "algorithm" not in entry:
                continue
            algorithm = entry["algorithm"]
            prefix = entry["prefix"]
            groups.setdefault(current_instance, {}).setdefault(algorithm, set()).add(
                prefix
            )
            if "interface" in entry:
                interfaces = (
                    local.setdefault(current_instance, {})
                    .setdefault(algorithm, {})
                    .setdefault(prefix, [])
                )
                if entry["interface"] not in interfaces:
                    interfaces.append(entry["interface"])

    result: ShowIsisSegmentRoutingLabelTableResult = {"instances": instances}
    if groups:
        result["prefixes"] = {
            instance: {algo: sorted(prefixes) for algo, prefixes in algorithms.items()}
            for instance, algorithms in groups.items()
        }
    if local:
        result["local_interfaces"] = local
    return result
