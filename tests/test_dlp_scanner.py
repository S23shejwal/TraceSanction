from src.detection.dlp_scanner import DLPScanner, is_valid_luhn, is_valid_verhoeff


def test_aadhaar_verhoeff_validation():
    assert is_valid_verhoeff("234123412346") is True
    # Invalid checksum should be rejected to prevent 12-digit false positives
    assert is_valid_verhoeff("234123412345") is False


def test_luhn_credit_card_validation():
    assert is_valid_luhn("4111111111111111") is True
    assert is_valid_luhn("4111111111111112") is False


def test_dlp_detects_and_redacts_secrets_and_indian_pii():
    scanner = DLPScanner()
    payload = (
        "Send invoice to PAN ABCDE1234F, Aadhaar 2341 2341 2346, "
        "AWS key AKIAIOSFODNN7EXAMPLE"
    )
    findings = scanner.scan(payload)
    types = {f.finding_type for f in findings}

    assert {"pan_number", "aadhaar_number", "aws_access_key"}.issubset(types)
    for finding in findings:
        assert "ABCDE1234F" not in finding.redacted_value
        assert "AKIAIOSFODNN7EXAMPLE" not in finding.redacted_value
        assert "*" in finding.redacted_value

        