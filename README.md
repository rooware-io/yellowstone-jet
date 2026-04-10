# Yellowstone Jet

External Solana transaction sender implementation.

Implements the Solana QUIC protocol for sending transactions.

## Features:

- Efficient transaction sending, implementing the Solana TPU client in proxy format
- Detailed configuration of all QUIC related parameters
- Solana JSONRPC support, with an rpc server that supports sendTransaction
- Full support for SwQoS
- Simulation and transaction sanitization support via external RPC
- Prometheus metrics
- Dynamic key loading via getIdentity/setIdentity
- Support for shield policies to determine eligible leaders for transaction forwarding
- Support for connecting to Triton's Cascade delivery network
- Optional remote TLS client auth signer daemon so Jet can authenticate QUIC handshakes without loading the private key locally

## Building

```
cargo build --release
```

## Usage

```
yellowstone-jet --config yellowstone.yaml
```

## Config file

A sample configuration file can be found [config.yml](https://github.com/rpcpool/yellowstone-jet/blob/main/apps/jet/config.yml)

### Remote TLS client auth signer

Jet can use a dedicated remote signer for TLS client authentication by configuring `identity.remote_signer`
instead of `identity.keypair`. A sample signer config is provided at [apps/tls-client-auth-signer/config.yml](apps/tls-client-auth-signer/config.yml),
additional documentation is in [apps/tls-client-auth-signer/README.md](apps/tls-client-auth-signer/README.md),
and a sample unit file is provided at [systemd/yellowstone-tls-client-auth-signer.service](systemd/yellowstone-tls-client-auth-signer.service).

This signer is intentionally narrow: it only signs the TLS 1.3 client `CertificateVerify` message, not arbitrary Solana transaction messages.

The drawback is that delegating this capability still lets that remote service authenticate outbound TLS handshakes as your configured network identity. If that service is compromised or misused, it can impersonate your client to validators or other peers for connection establishment, consume your connection quotas and reputation from its source IP, and generally act as that TLS-authenticated identity even though it still cannot sign Solana transaction messages.

### Systemd

Running Jet as a service under SystemD is our recommended approach. A sample systemd file is provided at [systemd/yellowstone-jet.service](systemd/yellowstone-jet.service).

To install:

```bash
sudo cp systemd/yellowstone-jet.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now yellowstone-jet
```

## Attribution

Created by the greybeards at [Triton One](https://triton.one)

Copyright (C) 2024 Triton One Ltd
