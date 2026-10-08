# Nostr Wallet Connect for LDK Server

This lets you use Nostr Wallet Connect with an LDK Server node.

## Install

```bash
cargo build --release
cargo install --path .
```

## Usage

```bash
nostr-wallet-connect-ldk --relay wss://relay.damus.io --ldk-server-url 127.0.0.1:3536 --macaroon-file ~/.ldk-server/bitcoin/macaroons/nwc.macaroon --tls-cert-file ~/.ldk-server/tls.crt
```

This will print a wallet connect uri to the console. Scan this with your wallet connect enabled wallet.
You may need to use a tool to turn the uri into a QR code.

`--macaroon` may be used instead of `--macaroon-file`. Use `--recv-only` to advertise only receive-side NWC methods.

Outgoing payments use a maximum routing fee of 1,000 satoshis by default. Set a
different limit with `--max-fee <SATS>`. The NWC-321 `pay` method can lower it
with its `max_fee` parameter.

## Macaroon permissions

Do not use `admin.macaroon`. It gives full control of your node. Create a
macaroon that has only the permissions this tool needs:

```bash
ldk-server-cli create-macaroon nwc --permissions node:read invoices:create payments:read payments:send
```

Save the `token` field of the output to `~/.ldk-server/bitcoin/macaroons/nwc.macaroon`, or
pass it with `--macaroon`.

For a receive-only setup with `--recv-only`, leave out `payments:send`.

## BIP-321 payments

The server implements the draft NWC-321 `pay` and `receive` methods. The `pay`
method accepts BIP-321 URIs with BOLT11 (`lightning`) or BOLT12 (`lno`)
instructions. When the URI contains both instruction types, the method selects
BOLT12.

The `receive` method returns a BIP-321 URI that contains a BOLT12 offer. If
`amount` is omitted, the offer accepts a variable amount.

The `pay` method does not select on-chain instructions. The server rejects
required proof-of-payment callbacks because it cannot safely open them. LDK
Server does not expose BOLT12 payer proofs. Thus, the response does not contain
`payer_proof`.
