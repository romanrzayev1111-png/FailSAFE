import base64

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.dkim import parse_dkim_record, probe_selectors


def test_rsa_reports_actual_key_size_on_matching_selector():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    payload = base64.b64encode(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()

    def lookup(name):
        if name == "selector1._domainkey.example.test":
            return [f"v=DKIM1; p={payload}"], "ok"
        return [], "nodata"

    result = probe_selectors("example.test", lookup, selectors=["selector1"])
    assert result["found"][0]["key_bits"] == 2048


def test_ed25519_accepts_unpadded_keys_and_preserves_invalid_record_behavior():
    value = base64.b64encode(bytes(range(32))).decode().rstrip("=")
    assert parse_dkim_record(f"v=DKIM1; k=ed25519; p={value}")["key_bits"] == 256
    assert parse_dkim_record("v=DKIM1; k=ed25519; p=Zm9v")["key_bits"] is None
    assert parse_dkim_record("v=DKIM1; p=invalid!")["error"] is None
    assert parse_dkim_record("v=DKIM1; p=")["revoked"] is True
