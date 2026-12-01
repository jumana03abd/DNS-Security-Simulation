# DNS-Security-Simulation
CSC 154 Group Project - DNSSEC simulation using RSA digital signatures, trust anchors, and secure DNS response validation.

## Running the Server

0. (Optional) Create and activate a virtual environment so the
   requirements are installed only for this project:

   ```
   python -m venv venv
   ```

   Activate it:

   - Windows (PowerShell): `venv\Scripts\Activate.ps1`
   - Windows (Command Prompt): `venv\Scripts\activate.bat`
   - macOS / Linux: `source venv/bin/activate`

   Your prompt should now start with `(venv)`. Activate it again in every
   new terminal you open (server and each client). Type `deactivate` to
   leave it.

   If PowerShell says running scripts is disabled, run this once and
   then try activating again:

   ```
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   ```

1. Install the requirements:

   ```
   pip install -r requirements.txt
   ```

2. Start the server:

   ```
   python server.py
   ```

   On the first run the server creates a 2048-bit RSA key pair and saves
   `server_private_key.pem` (kept locally, ignored by git) and
   `server_public_key.pem`. Later runs load the same key. The server prints
   the key fingerprint (trust anchor), for example:

   ```
   [SERVER] Key fingerprint (trust anchor): 4cb853ba...
   ```

3. In another terminal, start a client with that fingerprint:

   ```
   python client.py --fingerprint <fingerprint> --domain www.example.com
   ```

If port 5353 is already in use (on Windows, mDNS programs such as web
browsers often hold it), choose another port for both programs:

```
python server.py --port 5354
python client.py --port 5354 --fingerprint <fingerprint> --domain www.example.com
```

### Server details

- DNS records are stored in `dns_records.json`. Only `A` records are supported.
- Each response is signed with RSA-PSS over a SHA-256 hash of the canonical
  string described in `PROTOCOL.md`.
- **Signed fields:** name, record_type, address, key_id, ttl, inception,
  expiration, transaction_id, nonce
- **Unsigned fields (routing/processing only):** type, status, public_key,
  signature, error
- A signature is valid for 300 seconds after it is created.
- Unknown domain names, unsupported record types, and malformed queries get
  an unsigned `ERROR` response, which the client always rejects.
- The server logs each query and response. It never prints or sends the
  private key.
