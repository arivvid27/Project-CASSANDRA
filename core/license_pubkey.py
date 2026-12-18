"""The vendor's license-verification key (public half only; safe to ship).

Run ``python tools/license_gen.py keygen --out <private-key-file> --install`` once to create your
signing key pair and write the public key here. Keep the private key OFF this machine's repo.
While this is empty no license can validate, so CASSANDRA refuses to run guarding commands.
"""

PUBLIC_KEY_HEX = ""
