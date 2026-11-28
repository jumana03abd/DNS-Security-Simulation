import base64
import hashlib
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, utils

from crypto_utils import (
    PSS,
    canonicalize_record,
    get_key_fingerprint,
    load_public_key,
    validate_trust_anchor,
    verify_signature
)


# Generate temporary RSA keys for offline testing
def generate_test_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )


# Simulate server-side signing
def sign_test_record(record, private_key):
    signed_record = record.copy()

    canonical = canonicalize_record(signed_record)
    digest = hashlib.sha256(canonical).digest()

    signature = private_key.sign(
        digest,
        PSS,
        utils.Prehashed(hashes.SHA256())
    )

    signed_record["signature"] = base64.b64encode(
        signature
    ).decode("utf-8")

    return signed_record


# Validate the public key and signature
def validate_crypto(record, trusted_fingerprint):
    try:
        public_key = load_public_key(record["public_key"])

        if not validate_trust_anchor(
            public_key, trusted_fingerprint
        ):
            return False

        if record["key_id"] != get_key_fingerprint(public_key):
            return False

        return verify_signature(record, public_key)

    except (ValueError, TypeError, KeyError):
        return False


# Display individual test results
def check_test(name, actual, expected):
    passed = actual == expected

    print(f"{name}: {'PASS' if passed else 'FAIL'}")
    print(f"  Expected: {expected}")
    print(f"  Actual:   {actual}\n")

    return passed


def main():
    print("===== DNS SECURITY TESTS =====\n")

    server_private = generate_test_key()
    server_public = server_private.public_key()

    attacker_private = generate_test_key()
    attacker_public = attacker_private.public_key()

    trusted_fingerprint = get_key_fingerprint(server_public)

    public_pem = server_public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    now = int(time.time())

    record = {
        "type": "DNS_RESPONSE",
        "name": "www.example.com",
        "record_type": "A",
        "address": "192.168.1.10",
        "key_id": trusted_fingerprint,
        "public_key": public_pem,
        "ttl": 300,
        "inception": now,
        "expiration": now + 300,
        "transaction_id": "test123",
        "nonce": "random456",
        "status": "SUCCESS"
    }

    record = sign_test_record(record, server_private)

    results = []

    # Test 1: Valid DNS response
    results.append(check_test(
        "Test 1 - Valid signature",
        validate_crypto(record, trusted_fingerprint),
        True
    ))

    # Test 2: Modified domain name
    modified = record.copy()
    modified["name"] = "mail.example.com"

    results.append(check_test(
        "Test 2 - Modified domain name",
        validate_crypto(modified, trusted_fingerprint),
        False
    ))

    # Test 3: Modified IP address
    modified = record.copy()
    modified["address"] = "192.168.1.99"

    results.append(check_test(
        "Test 3 - Modified IP address",
        validate_crypto(modified, trusted_fingerprint),
        False
    ))

    # Test 4: Incorrect verification key
    results.append(check_test(
        "Test 4 - Incorrect public key",
        verify_signature(record, attacker_public),
        False
    ))

    # Test 5: Corrupted signature
    modified = record.copy()

    signature = bytearray(
        base64.b64decode(record["signature"])
    )

    signature[0] ^= 1

    modified["signature"] = base64.b64encode(
        signature
    ).decode("utf-8")

    results.append(check_test(
        "Test 5 - Corrupted signature",
        validate_crypto(modified, trusted_fingerprint),
        False
    ))

    # Test 6: Key substitution
    modified = record.copy()

    modified["address"] = "192.168.1.99"
    modified["key_id"] = get_key_fingerprint(attacker_public)

    modified["public_key"] = attacker_public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    modified = sign_test_record(
        modified, attacker_private
    )

    results.append(check_test(
        "Test 6 - Substituted key and signature",
        validate_crypto(modified, trusted_fingerprint),
        False
    ))

    # Display summary
    print("===== TEST SUMMARY =====")
    print(f"Passed: {sum(results)}/{len(results)}")

    if all(results):
        print("All offline cryptographic tests passed.")
    else:
        print("One or more tests failed.")

    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())


