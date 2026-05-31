# Nostr Wallet Connect for LDK Server

This lets you use Nostr Wallet Connect with an LDK Server node.

## Install

```bash
cargo build --release
cargo install --path .
```

## Usage

```bash
nostr-wallet-connect-ldk --relay wss://relay.damus.io --ldk-server-url 127.0.0.1:3000 --api-key-file ~/.ldk-server/bitcoin/api_key --tls-cert-file ~/.ldk-server/tls.crt
```

This will print a wallet connect uri to the console. Scan this with your wallet connect enabled wallet.
You may need to use a tool to turn the uri into a QR code.

`--api-key` may be used instead of `--api-key-file`. Use `--recv-only` to advertise only receive-side NWC methods.
