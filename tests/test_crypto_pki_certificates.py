"""Certificates of one type under one trustpoint."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

PARSERS = Path(__file__).parent / "parsers/iosxe"


@pytest.mark.parametrize(
    ("command", "fixture", "old", "new"),
    [
        (
            "show crypto pki certificates",
            "show_crypto_pki_certificates/001_sudi",
            "Certificate Serial Number (hex): ",
            "Certificate Serial Number (hex): 99",
        ),
        (
            "show crypto pki certificates verbose",
            "show_crypto_pki_certificates_verbose/001_basic",
            "Certificate Serial Number (hex): ",
            "Certificate Serial Number (hex): 99",
        ),
    ],
)
def test_second_certificate_is_not_dropped(
    command: str, fixture: str, old: str, new: str
) -> None:
    """A different certificate raises, and the same one printed twice doesn't."""
    output = (PARSERS / fixture / "input.txt").read_text().rstrip("\n")
    expected = Muninn().parse("iosxe", command, output)
    assert Muninn().parse("iosxe", command, f"{output}\n\n{output}\n") == expected
    assert old in output
    second = output.replace(old, new)
    with pytest.raises(ParseError, match="Two certificates of one type"):
        Muninn().parse("iosxe", command, f"{output}\n\n{second}\n")


def test_second_pem_certificate_is_not_dropped() -> None:
    """Two different PEM blocks under one heading type raise."""
    path = PARSERS / "show_crypto_pki_certificate_pem/001_basic/input.txt"
    lines = path.read_text().splitlines()
    start = lines.index("% General Purpose Certificate:")
    block = lines[start : lines.index("-----END CERTIFICATE-----", start) + 1]
    second = [*block[:2], *block[3:]]
    output = "\n".join([*lines[: start + len(block)], *second])
    with pytest.raises(ParseError, match="Two certificates of one type"):
        Muninn().parse("iosxe", "show crypto pki certificate pem", output)
