import time
import unittest
import base64

from client import create_query, validate_response
from security_tests import generate_test_key, sign_test_record
from crypto_utils import get_key_fingerprint

from cryptography.hazmat.primitives import serialization


class ClientValidationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.private_key = generate_test_key()
        cls.public_key = cls.private_key.public_key()

        cls.fingerprint = get_key_fingerprint(
            cls.public_key
        )

        cls.public_pem = cls.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

    def setUp(self):
        self.query = create_query("www.example.com")
        self.now = int(time.time())

        self.response = {
            "type": "DNS_RESPONSE",
            "transaction_id": self.query["transaction_id"],
            "nonce": self.query["nonce"],
            "name": self.query["name"],
            "record_type": self.query["record_type"],
            "address": "192.168.1.10",
            "ttl": 300,
            "key_id": self.fingerprint,
            "public_key": self.public_pem,
            "inception": self.now,
            "expiration": self.now + 300,
            "status": "SUCCESS"
        }

        self.response = sign_test_record(
            self.response, self.private_key
        )

    def validate(self, response):
        return validate_response(
            response,
            self.query,
            self.fingerprint
        )

    # Test 1: Valid response
    def test_valid_response(self):
        valid, message = self.validate(self.response)
        self.assertTrue(valid, message)

    # Test 2: Modified IP address
    def test_modified_address(self):
        self.response["address"] = "192.168.1.99"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("signature", message.lower())

    # Test 3: Incorrect transaction ID
    def test_transaction_id(self):
        self.response["transaction_id"] = "incorrect-id"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("transaction_id", message)

    # Test 4: Incorrect nonce
    def test_nonce(self):
        self.response["nonce"] = "incorrect-nonce"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("nonce", message)

    # Test 5: Incorrect domain name
    def test_domain(self):
        self.response["name"] = "mail.example.com"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("name", message)

    # Test 6: Incorrect record type
    def test_record_type(self):
        self.response["record_type"] = "AAAA"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("record_type", message)

    # Test 7: Expired signed response
    def test_expired_response(self):
        self.response["inception"] = self.now - 600
        self.response["expiration"] = self.now - 300

        self.response = sign_test_record(
            self.response, self.private_key
        )

        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("expired", message)

    # Test 8: Signature not yet valid
    def test_future_signature(self):
        self.response["inception"] = self.now + 300
        self.response["expiration"] = self.now + 600

        self.response = sign_test_record(
            self.response, self.private_key
        )

        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("not yet valid", message)

    # Test 9: Replayed response
    def test_replayed_response(self):
        new_query = create_query("www.example.com")

        valid, message = validate_response(
            self.response,
            new_query,
            self.fingerprint
        )

        self.assertFalse(valid)
        self.assertIn("transaction_id", message)

    # Test 10: Invalid IP address
    def test_invalid_address(self):
        self.response["address"] = "999.999.999.999"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("IPv4", message)

    # Test 11: Missing signature
    def test_missing_signature(self):
        del self.response["signature"]
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("signature", message)

    # Test 12: Invalid public key
    def test_invalid_public_key(self):
        self.response["public_key"] = "invalid-key"
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("public key", message)

    # Test 13: Incorrect key identifier
    def test_key_identifier(self):
        self.response["key_id"] = "0" * 64
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("Key identifier", message)

    # Test 14: Corrupted signature
    def test_corrupted_signature(self):
        signature = bytearray(
            base64.b64decode(self.response["signature"])
        )

        signature[0] ^= 1

        self.response["signature"] = base64.b64encode(
            signature
        ).decode("utf-8")

        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("signature", message.lower())

    # Test 15: Malformed response
    def test_malformed_response(self):
        valid, message = self.validate("invalid-response")
        self.assertFalse(valid)
        self.assertIn("format", message)

    # Test 16: Invalid TTL
    def test_invalid_ttl(self):
        self.response["ttl"] = -1
        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("TTL", message)

    # Test 17: Server error response
    def test_server_error(self):
        self.response["status"] = "ERROR"
        self.response["error"] = "Unknown domain"

        valid, message = self.validate(self.response)
        self.assertFalse(valid)
        self.assertIn("Unknown domain", message)


if __name__ == "__main__":
    unittest.main(verbosity=2)


