# DNS Security Simulation - Shared Specifications

## Networking
- Language: Python 3
- Transport: UDP
- Host: 127.0.0.1
- Port: 5353
- Message format: JSON
- Encoding: UTF-8

## Cryptography
- RSA key size: 2048 bits
- Signature algorithm: RSA-PSS
- Hash algorithm: SHA-256
- MGF: MGF1 with SHA-256
- Salt length: PSS.MAX_LENGTH
- Signature encoding: Base64
- Public key format: PEM
- Key ID: SHA-256 hex digest of DER public key
- Signature validity: 300 seconds

## DNS Query Fields
- type: DNS_QUERY
- transaction_id: unique string
- name: requested domain
- record_type: A
- nonce: random string

## Successful DNS Response Fields
- type: DNS_RESPONSE
- transaction_id
- name
- record_type
- address
- nonce
- ttl
- key_id
- public_key
- signature
- inception
- expiration
- status: SUCCESS

## Canonical Representation

Fields must be joined with "|" in this exact order:

name|record_type|address|key_id|ttl|inception|expiration|transaction_id|nonce

Encode the resulting string as UTF-8 before hashing.
Domain names must be lowercase.
Record types must be uppercase.
Timestamps must be integer Unix timestamps in seconds.
TTL must be an integer.
Use SHA-256 and RSA-PSS with Prehashed SHA-256.
Reject fields containing the "|" delimiter.

## Error Responses
- type: DNS_RESPONSE
- transaction_id
- name
- record_type
- nonce
- status: ERROR
- error: descriptive error message

Error responses must never be accepted as valid DNS answers.

## Trust Anchor
The client must independently obtain and configure the
trusted server public-key fingerprint before accepting
any DNS responses.

## File Ownership
- server.py: Server developer
- dns_records.json: Server developer
- client.py: Client developer
- security_tests.py: Client developer
- crypto_utils.py: Shared cryptographic module
