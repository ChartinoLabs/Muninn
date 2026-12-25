"""Read the paired rows printed for IOS-XE WRR queues."""

from muninn.parsers.iosxe._security import Lines, has_value, table_fields


def queue_values(lines: Lines, key_label: str, value_label: str) -> dict[str, int]:
    """Pair each numeric heading with the value in the same column."""
    header = lines.expect(key_label + r"\s*:(\s*\d+(?:\s+\d+)*)")
    keys = header[1].split()
    if len(set(keys)) != len(keys):
        raise ValueError(f"Duplicate column: {header[0]}")
    row = lines.expect(value_label + r"\s*:(.+)")
    values = table_fields(row[1], header[1])
    table: dict[str, int] = {}
    for key, value in zip(keys, values, strict=True):
        if has_value(value):
            if not value.isdecimal():
                raise ValueError(f"Invalid queue value: {row[0]}")
            table[key] = int(value)
    lines.finish()
    return table
