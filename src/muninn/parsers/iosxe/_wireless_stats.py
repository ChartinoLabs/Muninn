"""Client counters in wireless statistics reports."""

from typing import Annotated, TypedDict, cast

from muninn.parsers.iosxe._fields import counter_value
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

DeleteReason = Annotated[
    str, SchemaDoc("Delete reason as printed within this section.")
]


class DeleteReasons(TypedDict, total=False):
    """Counts by reason, scoped to the corresponding delete section."""

    controller_deletes: dict[DeleteReason, int]
    informational_delete_reason: dict[DeleteReason, int]
    client_initiate_delete: dict[DeleteReason, int]
    ap_deletes: dict[DeleteReason, int]


def counters(lines: Lines, label_pattern: str = r"[^:]+?") -> dict[str, int]:
    """Read a contiguous block of labeled counters, including zeroes."""
    values: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(rf"({label_pattern})\s*:\s*(.+)"):
        label = row[1]
        if label in seen:
            raise ValueError(f"Duplicate counter: {row[0]}")
        seen.add(label)
        value = counter_value(row[2], row[0])
        if value is not None:
            values[label] = value
    if not seen:
        raise ValueError(f"Expected counters, got: {lines.next_line}")
    return values


def section(lines: Lines, title: str) -> None:
    """Read a statistics heading and its underline."""
    lines.expect(title)
    lines.expect("-{3,}")


def delete_reasons(lines: Lines) -> DeleteReasons:
    """Read each group independently, since a reason can have multiple sources."""
    section(lines, "Total client delete reasons")
    result: dict[str, dict[str, int]] = {}
    while lines.next_line:
        while lines.take("-{3,}"):
            pass
        title = lines.expect(
            "Controller deletes|Informational Delete Reason|"
            "Client initiate delete|AP Deletes"
        )[0]
        key = title.lower().replace(" ", "_")
        if key in result:
            raise ValueError(f"Duplicate delete reason heading: {title}")
        lines.expect("-{3,}")
        lines.take("-{3,}")
        result[key] = counters(lines)
    if not result:
        raise ValueError("Missing delete reasons")
    return cast(DeleteReasons, result)
