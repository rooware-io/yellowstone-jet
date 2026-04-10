# TLS Client Auth Signer

`yellowstone-tls-client-auth-signer` is a narrow remote signer for TLS 1.3 client authentication.

It does not know anything about QUIC specifically. Its only job is to sign the TLS client `CertificateVerify`
message for a configured Ed25519 identity so another process can complete a mutual-TLS style handshake without
loading that private key locally.

## Scope

- Exposes `GetIdentity` so a client can learn or verify the configured public key
- Exposes `SignTlsClientAuth` so a client can sign the TLS 1.3 client auth message
- Rejects generic byte signing and non-TLS-client-auth payloads

## Drawback

Delegating this capability still gives the remote service the ability to authenticate outbound TLS handshakes as
your configured network identity. If that service is compromised or abused, it can impersonate your client to
validators or other peers for connection establishment, consume quotas or reputation associated with that identity,
and otherwise act as that TLS-authenticated network identity.

This is narrower than handing out a generic Solana signer because it still cannot sign Solana transaction messages,
but it is not equivalent to "no key access". You are delegating network identity use for TLS client auth.

## Files

- Example config: [config.yml](config.yml)
- Example unit file: [../../systemd/yellowstone-tls-client-auth-signer.service](../../systemd/yellowstone-tls-client-auth-signer.service)
