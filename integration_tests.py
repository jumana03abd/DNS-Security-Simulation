import socket
import json
import threading
import time
import unittest
import io

from contextlib import redirect_stdout
from cryptography.hazmat.primitives import serialization

from client import resolve_domain
from crypto_utils import get_key_fingerprint
from security_tests import generate_test_key, sign_test_record


class IntegrationTests(unittest.TestCase):

    def run_exchange(self, mode):
        # Generate temporary server keys
        private_key = generate_test_key()
        public_key = private_key.public_key()

        fingerprint = get_key_fingerprint(public_key)

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

        # Create a temporary UDP server
        server = socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        )

        server.bind(("127.0.0.1", 0))
        server.settimeout(5)

        port = server.getsockname()[1]
        server_errors = []

        def mock_server():
            try:
                data, address = server.recvfrom(8192)
                query = json.loads(data.decode("utf-8"))

                now = int(time.time())

                response = {
                    "type": "DNS_RESPONSE",
                    "transaction_id": query["transaction_id"],
                    "nonce": query["nonce"],
                    "name": query["name"],
                    "record_type": query["record_type"],
                    "address": "192.168.1.10",
                    "ttl": 300,
                    "key_id": fingerprint,
                    "public_key": public_pem,
                    "inception": now,
                    "expiration": now + 300,
                    "status": "SUCCESS"
                }

                # Create an expired response if requested
                if mode == "expired":
                    response["inception"] = now - 600
                    response["expiration"] = now - 300

                # Sign the DNS response
                response = sign_test_record(
                    response, private_key
                )

                # Modify the IP address after signing
                if mode == "tampered":
                    response["address"] = "192.168.1.99"

                server.sendto(
                    json.dumps(response).encode("utf-8"),
                    address
                )

            except Exception as error:
                server_errors.append(error)

            finally:
                server.close()

        thread = threading.Thread(target=mock_server)
        thread.start()

        # Capture the client's terminal output
        output = io.StringIO()

        try:
            with redirect_stdout(output):
                result = resolve_domain(
                    "www.example.com",
                    "A",
                    fingerprint,
                    "127.0.0.1",
                    port
                )
        finally:
            thread.join()

        self.assertFalse(server_errors, str(server_errors))

        return result, output.getvalue()

    def test_valid_signed_response(self):
        result, output = self.run_exchange("valid")

        self.assertTrue(result)
        self.assertIn("[ACCEPTED]", output)
        self.assertIn("IP address: 192.168.1.10", output)

    def test_tampered_signed_response(self):
        result, output = self.run_exchange("tampered")

        self.assertFalse(result)
        self.assertIn("[REJECTED]", output)
        self.assertIn(
            "Digital signature verification failed", output
        )
        self.assertNotIn("IP address:", output)

    def test_expired_signed_response(self):
        result, output = self.run_exchange("expired")

        self.assertFalse(result)
        self.assertIn("[REJECTED]", output)
        self.assertIn("Signature has expired", output)
        self.assertNotIn("IP address:", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
