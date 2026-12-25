"""Exercise IOS-XE security reports with partial and malformed entries."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"


@pytest.mark.parametrize(
    ("case", "prefix"),
    [
        ("show_crypto_pki_server_root_requests/001_pending", "1 "),
        ("show_crypto_entropy_status/001_requests", "1 "),
        ("show_ip_ssh_pubkey_server_all/001_tofu", "11.19.159.63"),
    ],
)
def test_invalid_rows(runtime: Muninn, case: str, prefix: str) -> None:
    """Reject malformed rows and duplicates within the same section."""
    path = _ROOT / case
    output = (path / "input.txt").read_text()
    command = path.parent.name.replace("_", " ")
    row = next(line for line in output.splitlines() if line.startswith(prefix))
    for extra, error in [(row, "Duplicate"), ("bad row", "bad row")]:
        with pytest.raises(ParseError, match=error):
            runtime.parse("iosxe", command, output.replace(row, row + "\n" + extra, 1))


def test_partial_server(runtime: Muninn) -> None:
    """Keep an unfamiliar state without carrying fields between servers."""
    output = (_ROOT / "show_crypto_pki_server/001_ra/input.txt").read_text()
    partial = output.split("Server's configuration")[0].replace("ios_ra", "other")
    partial = partial.replace("Status: enabled", "Status: --").replace(
        "enabled", "down"
    )
    result = runtime.parse("iosxe", "show crypto pki server", output + "\n" + partial)
    assert result["servers"]["other"] == {"state": "down"}


def test_repeated_serial(runtime: Muninn) -> None:
    """Allow a repeated serial only under a different issuer."""
    output = (_ROOT / "show_crypto_pki_trustpool/001_built_in/input.txt").read_text()
    with pytest.raises(ParseError, match="Duplicate.*04302A0B364CE2DA93"):
        runtime.parse("iosxe", "show crypto pki trustpool", output + "\n" + output)


def test_multiple_key_types(runtime: Muninn) -> None:
    """Keep different host key types for the same server."""
    output = (_ROOT / "show_ip_ssh_pubkey_server_all/001_tofu/input.txt").read_text()
    output = output.replace("11.19.159.64 ssh-rsa", "11.19.159.63 ssh-ed25519")
    result = runtime.parse("iosxe", "show ip ssh pubkey server all", output)
    assert set(result["configured"]["11.19.159.63"]) == {"ssh-rsa", "ssh-ed25519"}


def test_unreported_counters(runtime: Muninn) -> None:
    """Omit placeholders while retaining a new source status."""
    output = (_ROOT / "show_crypto_entropy_status/001_requests/input.txt").read_text()
    output = output.replace("Working      3     256/768", "Offline      -     N/A")
    result = runtime.parse("iosxe", "show crypto entropy status", output)
    assert result["sources"]["CPU jitter"] == {
        "number": 1,
        "type": "Prim",
        "status": "Offline",
    }


@pytest.mark.parametrize(
    "case",
    [
        "show_crypto_pki_server/001_ra",
        "show_crypto_pki_server_root_requests/001_pending",
        "show_crypto_pki_trustpool/001_built_in",
        "show_crypto_pki_crls/001_cache",
        "show_crypto_entropy_status/001_requests",
        "show_fips_status/001_ready",
    ],
)
def test_prompted_output(runtime: Muninn, case: str) -> None:
    """A command echo, CRLF, and a final prompt leave the result unchanged."""
    command = case.split("/")[0].replace("_", " ")
    output = (_ROOT / case / "input.txt").read_text()
    prompted = f"R1#{command}\n{output}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, prompted) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, output + "\nbad row")


def test_timer_alias(runtime: Muninn) -> None:
    """Both spellings accept spaced days and tolerate existing extra lines."""
    output = (_ROOT / "show_crypto_pki_timer_detail/001_sections/input.txt").read_text()
    output = output.replace("1283d11", "1283d 1")
    expected = runtime.parse("iosxe", "show crypto pki timers detail", output)
    assert (
        expected["Trustpool Timers"]["next_expiry"]["countdown"] == "1283d 1:50:32.327"
    )
    extra = output.replace("PKI Timers", "PKI Timers\nextra text")
    for form in ("timer", "timers"):
        assert (
            runtime.parse("iosxe", f"show crypto pki {form} detail", extra) == expected
        )


def test_public_key_compatibility(runtime: Muninn) -> None:
    """The shared parser still tolerates partial buffers and extra metadata."""
    output = (_ROOT / "show_crypto_key_mypubkey_rsa/001_basic/input.txt").read_text()
    partial = output.split("Key name:", 1)[0]
    extra = output.replace(" Key Data:", " extra metadata\n Key Data:")
    command = "show crypto key mypubkey rsa"
    assert runtime.parse("iosxe", command, partial + extra + "\nR1#") == runtime.parse(
        "iosxe", command, output
    )


def test_request_columns(runtime: Muninn) -> None:
    """Repeated IDs remain scoped when the subject or fingerprint is blank."""
    case = _ROOT / "show_crypto_pki_server_root_requests/001_pending/input.txt"
    output = case.read_text()
    row = next(line for line in output.splitlines() if line.startswith("1 "))
    fingerprint = row.split()[2]
    partial = row.replace(fingerprint, " " * len(fingerprint)).replace(
        "pending", "on-hold"
    )
    output = output.replace(row, row.split(" hostname")[0]) + "\n" + partial
    result = runtime.parse("iosxe", "show crypto pki server root requests", output)
    assert result["requests"]["RA"]["1"] == {
        "state": "pending",
        "fingerprint": fingerprint,
    }
    assert result["requests"]["Router"]["1"] == {
        "state": "on-hold",
        "subject_name": row.split()[-1],
    }


def test_full_request_state(runtime: Muninn) -> None:
    """A full state column and wrapped subject leave the fingerprint intact."""
    case = _ROOT / "show_crypto_pki_server_root_requests/001_pending/input.txt"
    output = case.read_text()
    command = "show crypto pki server root requests"
    expected = runtime.parse("iosxe", command, output)
    expected["requests"]["RA"]["1"]["state"] = "provisioned"
    output = output.replace("pending    ", "provisioned").replace(",cn=", ",\n     cn=")
    assert runtime.parse("iosxe", command, output) == expected


@pytest.mark.parametrize("blank", ["Prim", "Working", "3     256/768", "256/768"])
def test_entropy_columns(runtime: Muninn, blank: str) -> None:
    """Blank cells never shift the multiword name or adjacent counters."""
    output = (_ROOT / "show_crypto_entropy_status/001_requests/input.txt").read_text()
    row = output.splitlines()[1]
    output = output.replace(row, row.replace(blank, " " * len(blank)))
    result = runtime.parse("iosxe", "show crypto entropy status", output)
    source = result["sources"]["CPU jitter"]
    assert source.get("type") == (None if blank == "Prim" else "Prim")
    assert source.get("status") == (None if blank == "Working" else "Working")
    assert source.get("requests") == (None if blank.startswith("3") else 3)
    assert source.get("total_entropy_bits") == (None if "/" in blank else 768)


@pytest.mark.parametrize("name", ["x" * 21, "a longer entropy source name ", "fast  "])
def test_entropy_placeholders(runtime: Muninn, name: str) -> None:
    """A full-width source and partial bit pair retain the reported values."""
    output = (_ROOT / "show_crypto_entropy_status/001_requests/input.txt").read_text()
    output = output.replace("CPU jitter           ", name).replace("256/768", "256/-")
    output = output.replace("Working", "not set", 1).replace("1 " + name, "- " + name)
    result = runtime.parse(
        "iosxe",
        "show crypto entropy status",
        output.replace("60 minutes", "N/A minutes"),
    )
    assert "collection_interval_minutes" not in result
    assert result["sources"][name.strip()] == {
        "type": "Prim",
        "requests": 3,
        "entropy_bits": 256,
    }


def test_partial_engine(runtime: Muninn) -> None:
    """Wrapped capabilities and unavailable counters preserve their neighbors."""
    output = (_ROOT / "show_crypto_eli/001_hardware/input.txt").read_text()
    output = output.replace("AES, GCM", "AES,\n GCM").replace("2 active", "- active")
    output = output.replace("1/0/16049", "1/0/N/A").replace("86400", "--")
    output = output.replace("engine 1:", "engine -:")
    result = runtime.parse("iosxe", "show crypto eli", output)
    engine = result["engines"]["IOSXE-ESG(9)"]
    assert engine["capabilities"][2:4] == ["AES", "GCM"]
    assert engine["ipsec_sessions"] == {"max": 16000, "failed": 0, "created": 2}
    assert "lifetime_seconds" not in result["dh_pregeneration"]
    assert result["engines"]["Software Crypto Engine"] == {
        "dh_usage": {"in_use": 1, "freeing": 0},
    }


def test_crl_placeholders(runtime: Muninn) -> None:
    """Unreported CRL counts leave the revoked certificate intact."""
    case = _ROOT / "show_crypto_pki_server_ios_rootca_crl/002_revoked/input.txt"
    output = case.read_text().replace("entries: 1", "entries: -").replace("375", "N/A")
    result = runtime.parse("iosxe", "show crypto pki server ios_rootca crl", output)
    assert "02" in result["entries"]
    assert "number_of_crl_entries" not in result and "crl_size_bytes" not in result


def test_partial_crl_cache(runtime: Muninn) -> None:
    """A missing retrieval block and DER size do not hide cache totals."""
    output = (_ROOT / "show_crypto_pki_crls/001_cache/input.txt").read_text()
    output = (
        output.split("Retrieved from")[0]
        + "CRL DER is -- bytes"
        + output.split("350 bytes", 1)[1]
    )
    result = runtime.parse("iosxe", "show crypto pki crls", output)
    entry = result["crls"]["cn=root C=pki"]
    assert "distribution_point" not in entry and "der_size_bytes" not in entry
    assert result["parsed_crl_cache_current_size_bytes"] == 350


def test_trustpool_wrapping(runtime: Muninn) -> None:
    """Multiple continuations stay with the same name attribute."""
    output = (_ROOT / "show_crypto_pki_trustpool/001_built_in/input.txt").read_text()
    command = "show crypto pki trustpool"
    expected = runtime.parse("iosxe", command, output)
    first = next(iter(expected["certificates"].values()))
    del first["04302A0B364CE2DA93"]["status"]
    output = output.replace("Available", "--", 1).replace(
        "authorized use", "authorized\n     use"
    )
    assert runtime.parse("iosxe", command, output) == expected


def test_unreported_fields(runtime: Muninn) -> None:
    """Keep reported states when an adjacent field is unavailable."""
    output = (_ROOT / "show_crypto_pki_server/003_root/input.txt").read_text()
    server = runtime.parse(
        "iosxe", "show crypto pki server", output.replace("1 days", "-- days")
    )["servers"]["root"]
    assert (
        server["auto_rollover"] == "configured" and "overlap_period_days" not in server
    )
    fips = (_ROOT / "show_fips_status/001_ready/input.txt").read_text()
    assert runtime.parse(
        "iosxe", "show fips status", fips.replace("Running", "--")
    ) == {"scope": "Switch", "sesa_ready": True}


def test_ssh_missing_table(runtime: Muninn) -> None:
    """Only an explicit learned heading denotes an empty table."""
    output = (_ROOT / "show_ip_ssh_pubkey_server_all/001_tofu/input.txt").read_text()
    configured, heading, _ = output.partition("Learned TOFU Entries:")
    command = "show ip ssh pubkey server all"
    assert "learned" not in runtime.parse("iosxe", command, configured)
    assert runtime.parse("iosxe", command, configured + heading)["learned"] == {}
