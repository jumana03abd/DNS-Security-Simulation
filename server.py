import socket
import json
import time
import base64
import hashlib
import os
import argparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, utils

from crypto_utils import PSS, SIGNED_FIELDS, canonicalize_record, get_key_fingerprint


SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5353
BUFFER_SIZE = 8192

RECORDS_FILE = "dns_records.json"
PRIVATE_KEY_FILE = "server_private_key.pem"   # stays on the server (ignored by git)
PUBLIC_KEY_FILE = "server_public_key.pem"     # safe to share with clients

TTL = 300                # seconds
SIGNATURE_LIFETIME = 300  # seconds a signature stays valid

# Fields in a response that are NOT signed. They are only used for
# routing or processing the message. Every other field is listed in
# SIGNED_FIELDS (from crypto_utils.py) and is covered by the signature.
UNSIGNED_FIELDS = ("type", "status", "public_key", "signature", "error")


def load_or_create_keys():
    """Load the RSA key pair from disk, or create and save a new one."""

    if os.path.exists(PRIVATE_KEY_FILE):
        with open(PRIVATE_KEY_FILE, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None
            )
        print(f"[SERVER] Loaded private key from {PRIVATE_KEY_FILE}")

    else:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        with open(PRIVATE_KEY_FILE, "wb") as f:
            f.write(private_pem)

        print(f"[SERVER] Generated new 2048-bit RSA key pair")
        print(f"[SERVER] Saved private key to {PRIVATE_KEY_FILE}")

    public_key = private_key.public_key()

    # Export the public key so it can be given to clients
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    with open(PUBLIC_KEY_FILE, "w") as f:
        f.write(public_pem)

    return private_key, public_key, public_pem


def load_records():
    """Load DNS records from the JSON file."""

    with open(RECORDS_FILE, "r") as f:
        records = json.load(f)

    print(f"[SERVER] Loaded {len(records)} DNS names from {RECORDS_FILE}")
    return records


def sign_record(record, private_key):
    """Sign the canonical form of a record and add the signature to it."""

    # Build: name|record_type|address|key_id|ttl|inception|expiration|transaction_id|nonce
    canonical = canonicalize_record(record)

    # Hash with SHA-256, then sign the hash with RSA-PSS
    digest = hashlib.sha256(canonical).digest()

    signature = private_key.sign(
        digest,
        PSS,
        utils.Prehashed(hashes.SHA256())
    )

    record["signature"] = base64.b64encode(signature).decode("utf-8")
    return record


def make_error(query, message):
    """Create an error response. Error responses are not signed."""

    return {
        "type": "DNS_RESPONSE",
        "transaction_id": query.get("transaction_id", ""),
        "name": query.get("name", ""),
        "record_type": query.get("record_type", ""),
        "nonce": query.get("nonce", ""),
        "status": "ERROR",
        "error": message
    }


def handle_query(data, records, private_key, public_pem, key_id):
    """Turn the raw bytes of a query into a response dictionary."""

    # 1. Decode the JSON query
    try:
        query = json.loads(data.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return make_error({}, "Malformed query: not valid JSON")

    if not isinstance(query, dict):
        return make_error({}, "Malformed query: expected a JSON object")

    # 2. Check the query has the required fields
    if query.get("type") != "DNS_QUERY":
        return make_error(query, "Invalid message type")

    for field in ("transaction_id", "name", "record_type", "nonce"):
        if not isinstance(query.get(field), str) or query[field] == "":
            return make_error(query, f"Missing or invalid field: {field}")

    name = query["name"].lower()
    record_type = query["record_type"].upper()

    # 3. Look up the record
    if name not in records:
        return make_error(query, f"Unknown domain name: {name}")

    if record_type not in records[name]:
        return make_error(query, f"Unsupported record type: {record_type}")

    # 4. Build the response
    now = int(time.time())

    response = {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "name": name,
        "record_type": record_type,
        "address": records[name][record_type],
        "nonce": query["nonce"],
        "ttl": TTL,
        "key_id": key_id,
        "public_key": public_pem,
        "inception": now,
        "expiration": now + SIGNATURE_LIFETIME,
        "status": "SUCCESS"
    }

    # 5. Sign the response
    try:
        return sign_record(response, private_key)
    except ValueError as error:
        # For example, a field contained the "|" delimiter
        return make_error(query, f"Could not sign response: {error}")


def log_response(response):
    """Print a short summary of a response (never the private key)."""

    if response["status"] == "SUCCESS":
        print(f"[SERVER] Response: SUCCESS {response['name']} "
              f"{response['record_type']} -> {response['address']} "
              f"(valid until {response['expiration']})")
        print(f"[SERVER] Signature: {response['signature'][:40]}...")
    else:
        print(f"[SERVER] Response: ERROR - {response['error']}")


def main():
    parser = argparse.ArgumentParser(description="DNS Security Simulation Server")
    parser.add_argument("--host", default=SERVER_HOST, help="IP address to listen on")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help="UDP port to listen on")
    args = parser.parse_args()

    print("===== DNS SECURITY SERVER =====")

    private_key, public_key, public_pem = load_or_create_keys()
    key_id = get_key_fingerprint(public_key)
    records = load_records()

    print(f"[SERVER] Public key exported to {PUBLIC_KEY_FILE}")
    print(f"[SERVER] Key fingerprint (trust anchor): {key_id}")
    print(f"[SERVER] Signed fields:   {', '.join(SIGNED_FIELDS)}")
    print(f"[SERVER] Unsigned fields: {', '.join(UNSIGNED_FIELDS)}")

    # Create the UDP socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        server_socket.bind((args.host, args.port))
    except OSError:
        print(f"[SERVER] ERROR: Could not use UDP port {args.port}. "
              "Another program is probably using it.")
        print("[SERVER] Try a different port, for example: "
              "python server.py --port 5354")
        server_socket.close()
        return

    print(f"[SERVER] Listening on UDP {args.host}:{args.port}")
    print("[SERVER] Press Ctrl+C to stop.\n")

    try:
        # Wait at most 1 second for a packet, then loop again.
        # Without this, Ctrl+C does not work on Windows while waiting.
        server_socket.settimeout(1.0)

        while True:
            try:
                data, client_address = server_socket.recvfrom(BUFFER_SIZE)
            except socket.timeout:
                continue

            print(f"[SERVER] Query from {client_address[0]}:{client_address[1]}: "
                  f"{data.decode('utf-8', errors='replace')}")

            response = handle_query(data, records, private_key, public_pem, key_id)
            log_response(response)

            server_socket.sendto(
                json.dumps(response).encode("utf-8"),
                client_address
            )
            print()

    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down.")

    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
