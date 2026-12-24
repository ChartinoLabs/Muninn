"""Shared IOS-XE multicast value handling."""


def missing(value: str) -> bool:
    """Identify CLI placeholders without treating zero or stopped timers as unset."""
    return value.casefold() in {"", "-", "---", "?", "na", "n/a", "none", "not set"}


def unfold_flags(output: str, *, heading: str, column: str) -> list[str]:
    """Join wrapped flag lists aligned under their table column."""
    lines: list[str] = []
    offset = None
    for raw in output.expandtabs().splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        if line.startswith(heading) and column in raw:
            offset = raw.index(column)
        elif line.startswith("Interface:"):
            offset = None
        elif offset and len(raw) - len(raw.lstrip()) >= offset:
            lines[-1] += " " + line
            continue
        lines.append(line)
    return lines
