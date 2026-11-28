import socket
import json
import uuid
import secrets
import time
import ipaddress
import argparse

from crypto_utils import (
    load_public_key,
    get_key_fingerprint,
    validate_trust_anchor,
    verify_signature
)


SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5353
TIMEOUT = 5
BUFFER_SIZE = 8192

def create_query(name, record_type="A"):
    """Create a DNS query with a unique ID and nonce."""

    name = name.strip().lower()
    record_type = record_type.strip().upper()

    if not name or "|" in name:
        raise ValueError("Invalid domain name")

    if not record_type or "|" in record_type:
        raise ValueError("Invalid record type")

    query = {
        "type": "DNS_QUERY",
        "transaction_id": uuid.uuid4().hex,
        "name": name,
        "record_type": record_type,
        "nonce": secrets.token_hex(16)
    }

    return query

def validate_response(response, query, trusted_fingerprint):
    """Validate a DNS response before accepting its IP address."""

    # 1. Validate message format
    if not isinstance(response, dict):
        return False, "Invalid response format"

    if response.get("type") != "DNS_RESPONSE":
        return False, "Invalid message type"

    # 2. Match response to original query
    for field in (
        "transaction_id",
        "nonce",
        "name",
        "record_type"
    ):
        if response.get(field) != query[field]:
            return False, f"Mismatched {field}"

    # 3. Validate response status
    if response.get("status") == "ERROR":
        return False, (
            "Unverified server error: "
            + str(response.get("error", "Unknown error"))
        )

    if response.get("status") != "SUCCESS":
        return False, "Invalid response status"

    # 4. Verify all required fields are present
    required_fields = (
        "address",
        "ttl",
        "key_id",
        "public_key",
        "signature",
        "inception",
        "expiration"
    )

    for field in required_fields:
        if field not in response:
            return False, f"Missing required field: {field}"

    # 5. Validate record contents
    if response["record_type"] != "A":
        return False, "Unsupported record type"

    try:
        if not isinstance(response["address"], str):
            return False, "Invalid IPv4 address"

        ipaddress.IPv4Address(response["address"])

    except (ValueError, TypeError):
        return False, "Invalid IPv4 address"

    # 6. Validate TTL and timestamps
    for field in ("ttl", "inception", "expiration"):
        if type(response[field]) is not int:
            return False, f"Invalid {field}"

    if response["ttl"] <= 0:
        return False, "Invalid TTL"

    inception = response["inception"]
    expiration = response["expiration"]
    now = int(time.time())

    if expiration <= inception:
        return False, "Invalid signature validity period"

    if now < inception:
        return False, "Signature is not yet valid"

    if now >= expiration:
        return False, "Signature has expired"

    # 7. Load the server's public key
    try:
        public_key = load_public_key(response["public_key"])

    except (ValueError, TypeError):
        return False, "Invalid public key"

    # 8. Validate the trust anchor
    if not validate_trust_anchor(
        public_key, trusted_fingerprint
    ):
        return False, "Public key does not match trust anchor"

    # 9. Validate the key identifier
    actual_fingerprint = get_key_fingerprint(public_key)

    if response["key_id"] != actual_fingerprint:
        return False, "Key identifier mismatch"

    # 10. Verify the digital signature
    if not verify_signature(response, public_key):
        return False, "Digital signature verification failed"

    # All security checks passed
    return True, "DNS response successfully validated"

def send_query(query, host=SERVER_HOST, port=SERVER_PORT):
    """Send a DNS query and receive a JSON response."""

    try:
        # Create a UDP socket
        with socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as client_socket:

            client_socket.settimeout(TIMEOUT)

            # Connect to the expected UDP server
            client_socket.connect((host, port))

            # Convert the query into JSON bytes
            message = json.dumps(query).encode("utf-8")

            # Send the query
            client_socket.send(message)

            print(f"[CLIENT] Query sent to {host}:{port}")

            # Receive the server response
            data = client_socket.recv(BUFFER_SIZE)

            # Decode the JSON response
            response = json.loads(data.decode("utf-8"))

            print("[CLIENT] DNS response received")

            return response

    except socket.timeout:
        raise RuntimeError(
            "DNS server did not respond within the timeout"
        )

    except (json.JSONDecodeError, UnicodeDecodeError):
        raise RuntimeError(
            "Server returned an invalid JSON response"
        )

    except OSError as error:
        raise RuntimeError(
            f"Network communication failed: {error}"
        )

def resolve_domain(name, record_type, trusted_fingerprint,
                   host=SERVER_HOST, port=SERVER_PORT):
    """Query the DNS server and validate its response."""

    try:
        query = create_query(name, record_type)

        print("\n===== DNS QUERY =====")
        print(f"Domain: {query['name']}")
        print(f"Record type: {query['record_type']}")
        print(f"Transaction ID: {query['transaction_id']}")
        print(f"Nonce: {query['nonce']}")

        response = send_query(query, host, port)

        print("\n===== SECURITY VALIDATION =====")

        valid, message = validate_response(
            response,
            query,
            trusted_fingerprint
        )

        if not valid:
            print(f"[REJECTED] {message}")
            print("[CLIENT] DNS response is not trusted.")
            return False

        print("[PASS] Query fields match")
        print("[PASS] Signature validity period")
        print("[PASS] Trusted public key")
        print("[PASS] Key identifier")
        print("[PASS] Digital signature")

        print("\n===== VERIFIED DNS ANSWER =====")
        print(f"Domain: {response['name']}")
        print(f"IP address: {response['address']}")
        print(f"TTL: {response['ttl']} seconds")
        print("[ACCEPTED] DNS response is trusted.")

        return True

    except (RuntimeError, ValueError) as error:
        print(f"[ERROR] {error}")
        return False

def main():
    parser = argparse.ArgumentParser(
        description="DNS Security Simulation Client"
    )

    parser.add_argument(
        "--host",
        default=SERVER_HOST,
        help="DNS server IP address"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=SERVER_PORT,
        help="DNS server UDP port"
    )

    parser.add_argument(
        "--fingerprint",
        required=True,
        help="Trusted server SHA-256 public-key fingerprint"
    )

    parser.add_argument(
        "--domain",
        help="Domain name to resolve"
    )

    parser.add_argument(
        "--type",
        default="A",
        help="DNS record type"
    )

    args = parser.parse_args()

    trusted_fingerprint = args.fingerprint.strip().lower()

    if (
        len(trusted_fingerprint) != 64
        or any(
            char not in "0123456789abcdef"
            for char in trusted_fingerprint
        )
    ):
        parser.error("Invalid SHA-256 fingerprint")

    if not 1 <= args.port <= 65535:
        parser.error("Invalid port number")

    print("===== DNS SECURITY CLIENT =====")
    print(f"Server: {args.host}:{args.port}")
    print(f"Trusted fingerprint: {trusted_fingerprint}")

    # Single-query mode
    if args.domain:
        success = resolve_domain(
            args.domain,
            args.type,
            trusted_fingerprint,
            args.host,
            args.port
        )

        return 0 if success else 1

    # Interactive mode
    while True:
        try:
            name = input(
                "\nEnter domain name (or 'exit'): "
            ).strip()

            if name.lower() == "exit":
                print("Client closed.")
                break

            if not name:
                print("Please enter a domain name.")
                continue

            resolve_domain(
                name,
                args.type,
                trusted_fingerprint,
                args.host,
                args.port
            )

        except (KeyboardInterrupt, EOFError):
            print("\nClient closed.")
            break

    return 0


if __name__ == "__main__":
    raise SystemExit(main())








