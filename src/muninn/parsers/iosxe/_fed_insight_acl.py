"""Read IOS-XE FED Insight ACL tables with sparse continuation rows."""

import re
from collections.abc import Iterable, Iterator
from typing import Annotated

from muninn.parsers.iosxe._fed_insight_l2l3 import Row, insight_lines, table
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

AclOid = Annotated[str, SchemaDoc("ACL object ID.")]
GroupOid = Annotated[str, SchemaDoc("ACL group object ID.")]
Priority = Annotated[str, SchemaDoc("Rule priority.")]
SysportGid = Annotated[str, SchemaDoc("System port global ID.")]


def report(output: str) -> Lines:
    """Remove a labeled, abbreviated, or left-truncated command echo."""
    lines = insight_lines(output)
    lines.take(r"(?i)(?:command::? show |[\w.-]+[#>](?:\$|sh )).*fwd-asic insight .+")
    return lines


def boolean(value: str) -> bool:
    """Validate a printed true/false flag before converting it."""
    if value.casefold() not in {"true", "false"}:
        raise ValueError(f"Invalid boolean: {value}")
    return value.casefold() == "true"


def summary_lines(output: str) -> Lines:
    """Normalize plain dashed borders for the shared Insight table reader."""
    lines = report(output)
    return Lines.from_rows(
        ["+" + line if re.fullmatch(r"-+", line) else line for line in lines.rows]
    )


def open_table(output: str, header: str) -> Iterator[Row]:
    """Some ACL captures begin at the column headings without a top border."""
    lines = insight_lines(output)
    if lines.next_line.startswith("|") and len(lines.rows) > 1:
        lines.rows.appendleft(lines.rows[1])
    yield from table(lines, header)
    lines.finish()


def groups(rows: Iterable[Row], column: str, prefix: str = "") -> Iterator[list[Row]]:
    """Collect continuation rows until the next identifier in the given column."""
    group: list[Row] = []
    for row in rows:
        value = row.fields[column]
        if value and value.startswith(prefix):
            if group:
                yield group
            group = []
        elif not group:
            raise ValueError(f"Missing {column}: {row.line}")
        group.append(row)
    if group:
        yield group


def column_values(group: list[Row], column: str) -> list[str]:
    """Extract an ordered column, leaving the rest for scalar conversion."""
    values = [row.fields.pop(column) for row in group]
    return [value for value in values if not is_placeholder(value)]


def combine(group: list[Row], labels: dict[str, str] | None = None) -> Row:
    """Merge unique fields, splitting labels only within the indicated columns."""
    fields: dict[str, str] = {}
    for row in group:
        for column, value in row.fields.items():
            if is_placeholder(value):
                continue
            name = column
            if labels and column in labels:
                name, sep, value = value.partition(":")
                name = name.strip().lower()
                if not sep or name not in labels[column].split():
                    raise ValueError(f"Invalid {column}: {row.line}")
            add(fields, name, value.strip(), row.line)
    return Row("\n".join(row.line for row in group), fields)
