import base64
import hashlib
import binascii

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.exceptions import InvalidSignature


# RSA-PSS configuration
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH
)
# Fields included in the digital signature
SIGNED_FIELDS = (
    "name",
    "record_type",
    "address",
    "key_id",
    "ttl",
    "inception",
    "expiration",
    "transaction_id",
    "nonce"
)


def canonicalize_record(record):
    """Convert a DNS record into deterministic UTF-8 bytes."""

    values = []

    for field in SIGNED_FIELDS:
        if field not in record:
            raise ValueError(f"Missing required field: {field}")

        value = record[field]

        if field in ("ttl", "inception", "expiration"):
            if type(value) is not int:
                raise ValueError(f"{field} must be an integer")
        else:
            if not isinstance(value, str) or not value:
                raise ValueError(f"Invalid field: {field}")

        value = str(value)

        if "|" in value:
            raise ValueError(f"Invalid delimiter in {field}")

        values.append(value)

    if record["name"] != record["name"].lower():
        raise ValueError("Domain name must be lowercase")

    if record["record_type"] != record["record_type"].upper():
        raise ValueError("Record type must be uppercase")

    canonical = "|".join(values)

    return canonical.encode("utf-8")
def load_public_key(pem_data):
    """Load an RSA public key from PEM data."""

    if isinstance(pem_data, str):
        pem_data = pem_data.encode("utf-8")

    public_key = serialization.load_pem_public_key(pem_data)

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Public key must be an RSA key")

    if public_key.key_size < 2048:
        raise ValueError("RSA key must be at least 2048 bits")

    return public_key
def get_key_fingerprint(public_key):
    """Calculate the SHA-256 fingerprint of a public key."""

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return hashlib.sha256(public_bytes).hexdigest()

def validate_trust_anchor(public_key, trusted_fingerprint):
    """Check whether a public key matches the trust anchor."""

    actual_fingerprint = get_key_fingerprint(public_key)

    return actual_fingerprint == trusted_fingerprint
def verify_signature(record, public_key):
    """Verify the digital signature of a DNS record."""

    try:
        # Reconstruct the canonical DNS record
        canonical = canonicalize_record(record)

        # Calculate the SHA-256 digest
        digest = hashlib.sha256(canonical).digest()

        # Decode the Base64 signature
        signature = base64.b64decode(
            record["signature"],
            validate=True
        )

        # Verify the signature using RSA-PSS
        public_key.verify(
            signature,
            digest,
            PSS,
            utils.Prehashed(hashes.SHA256())
        )

        return True

    except (InvalidSignature, ValueError, KeyError,
            TypeError, binascii.Error):
        return False


