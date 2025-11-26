How TLS Provides CONFIDENTIALITY
Definition: Confidentiality ensures that transmitted data cannot be read by unauthorized parties who may intercept network traffic.

Mechanisms:

1. Asymmetric Encryption (During Handshake)
- Client and server use public key cryptography to establish a shared secret
- For GitHub (TLS 1.3): Uses Elliptic Curve Diffie-Hellman Ephemeral (ECDHE) with x25519 curve
- Client generates a key pair and sends public key in Client Hello
- Server generates its key pair and sends public key in Server Hello
- Both compute the same shared secret using their private key and the other's public key
- This shared secret is never transmitted over the network

2 Symmetric Encryption (For Application Data)
- After handshake, all data is encrypted with symmetric cipher (AES-128-GCM for GitHub)
- Symmetric keys are derived from the shared secret using a Key Derivation Function (KDF)
- Much faster than asymmetric encryption for bulk data
- For GitHub: AES-128 in GCM mode provides authenticated encryption

3. Perfect Forward Secrecy (PFS)
- Ephemeral keys (ECDHE) are generated fresh for each session
- Even if server's long-term private key is compromised later, past sessions remain secure
- Old session keys cannot be derived from current key compromise
- GitHub uses x25519 ephemeral key exchange which provides this protection
