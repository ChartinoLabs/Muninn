"""Parser for 'show policy-map' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map import ShowPolicyMapResultWithNulls


WredClass = Annotated[str, SchemaDoc("Class value from the WRED threshold table.")]
ClassName = Annotated[str, SchemaDoc("Class map name.")]
PolicyMapName = Annotated[str, SchemaDoc("Policy map name.")]


class PoliceEntry(TypedDict):
    """Schema for a police action."""

    cir_bps: NotRequired[int]
    cir_percent: NotRequired[int]
    bc_bytes: NotRequired[int]
    bc_ms: NotRequired[int]
    pir_bps: NotRequired[int]
    pir_percent: NotRequired[int]
    be_bytes: NotRequired[int]
    be_ms: NotRequired[int]
    rate_bps: NotRequired[int]
    rate_pps: NotRequired[int]
    rate_percent: NotRequired[int]
    conform_actions: NotRequired[list[str]]
    exceed_actions: NotRequired[list[str]]
    violate_actions: NotRequired[list[str]]


class ShapeEntry(TypedDict):
    """Schema for a traffic shaping action."""

    type: str
    cir_percent: NotRequired[int]
    cir_bps: NotRequired[int]
    bc_bits: NotRequired[int]
    be_bits: NotRequired[int]


class PriorityEntry(TypedDict):
    """Schema for a priority action (bare ``priority`` sets only ``enabled``)."""

    enabled: bool
    level: NotRequired[int]
    kbps: NotRequired[int]
    percent: NotRequired[int]


class BandwidthEntry(TypedDict):
    """Schema for a bandwidth allocation."""

    kbps: NotRequired[int]
    percent: NotRequired[int]
    remaining_percent: NotRequired[int]
    remaining_ratio: NotRequired[int]


class QueueLimitEntry(TypedDict):
    """Schema for a queue limit."""

    packets: int


class WredClassEntry(TypedDict):
    """Schema for one row of the WRED threshold table."""

    min_threshold: int
    max_threshold: int
    mark_probability: str


class WredEntry(TypedDict):
    """Schema for WRED configuration."""

    type: str
    exponential_weight: int
    classes: NotRequired[dict[WredClass, WredClassEntry]]


class ClassEntry(TypedDict):
    """Schema for a single class within a policy-map."""

    police: NotRequired[PoliceEntry]
    shape: NotRequired[ShapeEntry]
    priority: NotRequired[PriorityEntry]
    bandwidth: NotRequired[BandwidthEntry]
    fair_queue: NotRequired[bool]
    queue_limit: NotRequired[QueueLimitEntry]
    wred: NotRequired[WredEntry]
    service_policy: NotRequired[str]


class PolicyMapEntry(TypedDict):
    """Schema for a single policy-map."""

    classes: NotRequired[dict[ClassName, ClassEntry]]


class ShowPolicyMapResult(TypedDict):
    """Schema for 'show policy-map' parsed output."""

    policy_maps: dict[PolicyMapName, PolicyMapEntry]


_POLICY_MAP_RE = re.compile(r"^\s*Policy Map (?P<name>\S+)\s*$")
_CLASS_RE = re.compile(r"^\s*Class (?P<name>\S+)\s*$")
_POLICE_RE = re.compile(r"^\s*police (?P<spec>.+?)\s*$")
_POLICE_CIR_RE = re.compile(
    r"^cir (?:percent (?P<cir_percent>\d+)|(?P<cir_bps>\d+))"
    r" bc (?P<bc>\d+)(?P<bc_ms> ms)?"
    r" pir (?:percent (?P<pir_percent>\d+)|(?P<pir_bps>\d+))"
    r" be (?P<be>\d+)(?P<be_ms> ms)?$"
)
_POLICE_SINGLE_RATE_RE = re.compile(
    rf"^cir (?P<cir_bps>{NUMBER}) bc (?P<bc_bytes>{NUMBER})$"
)
_POLICE_RATE_RE = re.compile(
    r"^rate (?:percent (?P<rate_percent>\d+)|(?P<rate_bps>\d+)|"
    rf"(?P<rate_pps>{NUMBER}) pps)$"
)
_POLICE_PERCENT_RE = re.compile(
    rf"^percent (?P<cir_percent>{NUMBER}) "
    rf"(?P<bc_ms>{NUMBER}) ms (?P<be_ms>{NUMBER}) ms$"
)
_POLICE_POSITIONAL_RE = re.compile(
    r"^(?P<cir_bps>\d+) (?P<bc_bytes>\d+) (?P<be_bytes>\d+)$"
)
_POLICE_ACTION_RE = re.compile(
    r"^\s*(?P<kind>conform|exceed|violate)-action (?P<action>.+?)\s*$"
)
_SHAPE_RE = re.compile(r"^\s*(?P<type>\w+) Rate Traffic Shaping\s*$")
_SHAPE_CIR_RE = re.compile(
    r"^\s*cir (?P<cir>\d+) \(bps\)"
    r"(?: bc (?P<bc>\d+) \(bits\))?"
    r"(?: be (?P<be>\d+) \(bits\))?\s*$"
)
_PRIORITY_RE = re.compile(
    r"^\s*priority"
    rf"(?: level (?P<level>{NUMBER})| (?P<value>\d+) \((?P<unit>kbps|%)\))?\s*$"
)
_BANDWIDTH_RE = re.compile(
    r"^\s*bandwidth "
    rf"(?:(?P<percent>{NUMBER}) \(%\)|(?P<kbps>\d+) \(kbps\)"
    r"|remaining (?P<remaining_percent>\d+) \(%\)"
    rf"|remaining ratio (?P<remaining_ratio>{NUMBER}))\s*$"
)
_FAIR_QUEUE_RE = re.compile(r"^\s*fair-queue\s*$")
_QUEUE_LIMIT_RE = re.compile(r"^\s*queue-limit (?P<packets>\d+) packets\s*$")
_SERVICE_POLICY_RE = re.compile(r"^\s*service-policy (?P<name>\S+)\s*$")
_WRED_RE = re.compile(r"^\s*(?P<type>\S+) wred, exponential weight (?P<weight>\d+)\s*$")
_WRED_ROW_RE = re.compile(
    r"^\s*(?P<cls>\d+)\s+(?P<min>\d+)\s+(?P<max>\d+)"
    r"\s+(?P<prob>\d+/\d+)\s*$"
)
# Lines starting with an action keyword this parser handles; any such line that
# no handler accepted is an unhandled form and must raise, not be dropped.
_ACTION_KEYWORD_RE = re.compile(
    r"^\s*(?:police|priority|bandwidth|queue-limit|service-policy|shape"
    r"|random-detect|cir|(?:conform|exceed|violate)-action)\b"
    r"|^\s*\S+ (?:Rate Traffic Shaping|wred\b)",
    re.IGNORECASE,
)
# A four-column WRED table row (excluding the 'class ...' header).
_WRED_ROW_LIKE_RE = re.compile(r"^\s*(?:\d+\s+\S+\s+\S+\s+\S+|\S+\s+\d+\s+\d+\s+\d+/)")


def _police_cir(m: re.Match[str]) -> dict[str, Any]:
    """Build police fields from a 'cir ... bc ... pir ... be ...' spec match."""
    police: dict[str, Any] = {}
    for key in ("cir_percent", "cir_bps", "pir_percent", "pir_bps"):
        if m.group(key):
            police[key] = int(m.group(key))
    for key in ("bc", "be"):
        unit = "ms" if m.group(f"{key}_ms") else "bytes"
        police[f"{key}_{unit}"] = int(m.group(key))
    return police


def _parse_police_spec(spec: str) -> PoliceEntry:
    """Parse the arguments following the 'police' keyword.

    Raises:
        ValueError: If the spec matches none of the recognised police forms.
    """
    if m := _POLICE_CIR_RE.match(spec):
        return cast(PoliceEntry, _police_cir(m))
    for pattern in (
        _POLICE_SINGLE_RATE_RE,
        _POLICE_RATE_RE,
        _POLICE_POSITIONAL_RE,
        _POLICE_PERCENT_RE,
    ):
        if m := pattern.fullmatch(spec):
            return cast(
                PoliceEntry,
                {k: int(v) for k, v in m.groupdict().items() if v and v.isdecimal()},
            )
    msg = f"Unrecognised police line: 'police {spec}'"
    raise ValueError(msg)


def _police_action(line: str, entry: dict[str, Any]) -> bool:
    if "police" not in entry or not (match := _POLICE_ACTION_RE.match(line)):
        return False
    key = f"{match['kind']}_actions"
    entry["police"].setdefault(key, []).append(match["action"])
    return True


def _try_police(line: str, entry: dict[str, Any]) -> bool:
    """Handle 'police ...' and its indented action lines."""
    if not (m := _POLICE_RE.match(line)):
        return _police_action(line, entry)
    spec, *actions = re.split(r"\s+(?=(?:conform|exceed|violate)-action )", m["spec"])
    entry["police"] = _parse_police_spec(spec)
    for action in actions:
        if not _police_action(action, entry):
            raise ValueError(f"Invalid police action: {line}")
    return True


def _try_shape(line: str, entry: dict[str, Any]) -> bool:
    """Handle '<Type> Rate Traffic Shaping' and its 'cir' line."""
    if m := _SHAPE_RE.match(line):
        entry["shape"] = {"type": m.group("type").lower()}
        return True
    if "shape" in entry and (m := re.fullmatch(rf"\s*cir ({NUMBER})%\s*", line)):
        if m[1].isdecimal():
            entry["shape"]["cir_percent"] = int(m[1])
        return True
    if "shape" in entry and (m := _SHAPE_CIR_RE.match(line)):
        entry["shape"]["cir_bps"] = int(m.group("cir"))
        for key in ("bc", "be"):
            if m.group(key):
                entry["shape"][f"{key}_bits"] = int(m.group(key))
        return True
    return False


def _try_wred(line: str, entry: dict[str, Any]) -> bool:
    """Handle the WRED header line and threshold table rows."""
    if m := _WRED_RE.match(line):
        entry["wred"] = {
            "type": m.group("type"),
            "exponential_weight": int(m.group("weight")),
        }
        return True
    if "wred" in entry and (m := _WRED_ROW_RE.match(line)):
        entry["wred"].setdefault("classes", {})[m.group("cls")] = {
            "min_threshold": int(m.group("min")),
            "max_threshold": int(m.group("max")),
            "mark_probability": m.group("prob"),
        }
        return True
    return False


def _try_priority(line: str, entry: dict[str, Any]) -> bool:
    """Handle 'priority [value (kbps|%)]'."""
    m = _PRIORITY_RE.match(line)
    if not m:
        return False
    priority: dict[str, Any] = {"enabled": True}
    if m["level"] and m["level"].isdecimal():
        priority["level"] = int(m["level"])
    if m.group("value"):
        unit = "kbps" if m.group("unit") == "kbps" else "percent"
        priority[unit] = int(m.group("value"))
    entry["priority"] = priority
    return True


def _try_simple(line: str, entry: dict[str, Any]) -> bool:
    """Handle bandwidth, queue-limit, and service-policy lines."""
    if m := _BANDWIDTH_RE.match(line):
        entry["bandwidth"] = {
            k: int(v) for k, v in m.groupdict().items() if v and v.isdecimal()
        }
        return True
    if _FAIR_QUEUE_RE.match(line):
        entry["fair_queue"] = True
        return True
    if m := _QUEUE_LIMIT_RE.match(line):
        entry["queue_limit"] = {"packets": int(m.group("packets"))}
        return True
    if m := _SERVICE_POLICY_RE.match(line):
        entry["service_policy"] = m.group("name")
        return True
    return False


def _reject_unhandled_action(line: str, entry: dict[str, Any]) -> None:
    """Raise if an unhandled class-body line is an action keyword or WRED row.

    Raises:
        ValueError: If the line is a known action in an unhandled form.
    """
    if "wred" in entry and re.fullmatch(
        r"class\s+min-threshold\s+max-threshold\s+mark-probablity|-+", line.strip()
    ):
        return
    if _ACTION_KEYWORD_RE.search(line) or (
        "wred" in entry and _WRED_ROW_LIKE_RE.match(line)
    ):
        msg = f"Unrecognised policy-map action line: '{line.strip()}'"
        raise ValueError(msg)


_CLASS_HANDLERS = (_try_police, _try_shape, _try_wred, _try_priority, _try_simple)


def _section(
    entries: dict[str, Any], header: re.Match[str], *, strict: bool
) -> dict[str, Any]:
    if strict and header["name"] in entries:
        raise ValueError(f"Duplicate policy-map heading: {header[0]}")
    return entries.setdefault(header["name"], {})


def _class_line(line: str, entry: dict[str, Any], *, strict: bool) -> None:
    if strict:
        for field, pattern in (
            ("police", _POLICE_RE),
            ("priority", _PRIORITY_RE),
            ("bandwidth", _BANDWIDTH_RE),
            ("fair_queue", _FAIR_QUEUE_RE),
            ("shape", _SHAPE_RE),
            ("queue_limit", _QUEUE_LIMIT_RE),
            ("service_policy", _SERVICE_POLICY_RE),
            ("wred", _WRED_RE),
        ):
            if field in entry and pattern.match(line):
                raise ValueError(f"Duplicate policy-map action: {line}")
        if line.strip().startswith("cir ") and len(entry.get("shape", {})) > 1:
            raise ValueError(f"Duplicate shaping rate: {line}")
    if not any(handler(line, entry) for handler in _CLASS_HANDLERS):
        _reject_unhandled_action(line, entry)


@register(OS.CISCO_IOSXE, "show policy-map")
# Single-token subcommands are excluded so e.g. a bare `show policy-map session`
# never routes here; multi-token subcommands cannot match the single `\S+`.
@register(
    OS.CISCO_IOSXE,
    r"show policy-map (?P<policy_name>"
    r"(?!(?:interface|control-plane|multipoint|session|target|type|apn)$)\S+)",
    doc_template="show policy-map <policy-name>",
)
class ShowPolicyMapParser(
    BaseParser[ShowPolicyMapResult, "ShowPolicyMapResultWithNulls"]
):
    """Parser for 'show policy-map [<policy-name>]' on IOS-XE.

    Example output:
        Policy Map parent
            Class class-default
                Average Rate Traffic Shaping
                cir 10000000 (bps)
                service-policy child
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapResult:
        """Parse 'show policy-map' output.

        Args:
            output: Raw CLI output from 'show policy-map'.

        Returns:
            Policy-maps keyed by name, each with its classes keyed by name.

        Raises:
            ValueError: If no policy-map is found in the output, or a class
                line uses a known action keyword (police, priority, bandwidth,
                queue-limit, service-policy, shaping, WRED) in an unhandled form.
        """
        policy_maps: dict[str, dict[str, Any]] = {}
        policy: dict[str, Any] | None = None
        entry: dict[str, Any] | None = None

        # Check for duplicates in the new layouts without changing older
        # displays which can repeat headings.
        extended = bool(
            re.search(
                r"(?m)^[ \t]*(?:priority level |police (?:percent |rate .+ pps)|"
                r"bandwidth remaining ratio |cir \S+%|bandwidth \S+ \(%\)|"
                r"police cir \S+ bc \S+[ \t]*\r?$)",
                output,
            )
        )
        if extended:
            output = command_body(output, r"show policy-map(?: \S+)?")
        for line in output.splitlines():
            if not line.strip():
                continue
            if m := _POLICY_MAP_RE.match(line):
                policy = _section(policy_maps, m, strict=extended)
                entry = None
            elif policy is not None and (m := _CLASS_RE.match(line)):
                entry = _section(policy.setdefault("classes", {}), m, strict=extended)
            elif entry is not None:
                _class_line(line, entry, strict=extended)
            elif extended and _ACTION_KEYWORD_RE.match(line):
                raise ValueError(f"Expected policy-map heading, got: {line}")

        if not policy_maps:
            msg = "No policy-map entries found in output"
            raise ValueError(msg)

        return cast(ShowPolicyMapResult, {"policy_maps": policy_maps})
