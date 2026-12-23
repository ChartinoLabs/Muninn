"""Fingerprints in IOS-XE 'show crypto pki trustpoint status'."""

import re
from pathlib import Path

from muninn import Muninn

COMMAND = "show crypto pki trustpoint status"
OUTPUT = (
    Path(__file__).parent
    / "parsers/iosxe/show_crypto_pki_trustpoint_status/001_basic/input.txt"
).read_text()


def test_masked_fingerprint_is_not_part_of_subject() -> None:
    """Shared captures often have their fingerprints masked."""
    output = re.sub(r"\b[0-9A-F]{8}\b", "XXXXXXXX", OUTPUT)
    trustpoint = Muninn().parse("iosxe", COMMAND, output)["trustpoints"][
        "SLA-TrustPoint"
    ]
    issuing_ca = trustpoint["certificates"]["issuing_ca"]
    assert issuing_ca["subject_name"] == "cn=Cisco Licensing Root CA,o=Cisco"
    assert issuing_ca["fingerprint_md5"] == " ".join(["XXXXXXXX"] * 4)
