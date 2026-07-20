# Simple ssh client

Building from 0 a ssh2 client learning project.

The goal of this project is to learn **C** from 0, and understand at byte-level how ssh handshake 
works by implementing sockets, binary serialization, endianness, key-exchange, and
identity verification.

The only external dependency used is **libsodium**, for crypto primitives (curve25519,
ed25519, SHA-256).

# What does it do

Started this a few weeks ago so, so far the client connects to an OpenSSH server and completes 
the key exchange and server authentication through the SSH protocol:
 
- Opens TCP connection and exchanges version banners.
- Bidirectional algorithm (KEXINIT) negotiation: parses the server's lists and sends its own.
- Curve25519 key exchange: generates an ephemeral pair, sends its public key, receives the
  server's, and calculates the shared secret.
- Calculates the exchange hash (H) by concatenating the whole exchange and hashing it.
- Verifies the server's ed25519 signature over H, proving the server owns the private key
  of its host key. This works consistently against a real OpenSSH server.
- Derives the session keys (AES-256-GCM keys and IVs) from K and H.
- Sends its NEWKEYS message.

In short, it reaches the point right before encryption is turned on.

## Not yet
No traffic encryption, no authentication, no remote commands, no known_hosts
check. It reaches the handshake up to key derivation. Learning project — not
for real use.

Updates and refactors coming. Working on this on my free time.
