"""IOS-XR IGP and traffic engineering command replies."""

import re

from ._cli_lines import Lines as CliLines

# Match an unreported value without accepting arbitrary text in numeric columns.
MISSING = r"(?i:--?|n/a|none|not set|unknown)"
NUMBER = rf"(\d+|{MISSING})"


class Lines(CliLines):
    """Consume a single reply, excluding a final standalone router prompt."""

    def __init__(self, output: str) -> None:
        """Leave embedded prompts intact so multiple replies fail validation."""
        super().__init__(re.sub(r"\n[ \t]*[\w./:()-]*#\s*\Z", "", output))


def numbers(**values: str | None) -> dict[str, int]:
    """Convert NUMBER captures, omitting absent columns and placeholders."""
    return {
        key: int(value) for key, value in values.items() if value and value.isdecimal()
    }
