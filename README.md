# Flop App — FLOP Testnet Agent for Android

**Java-native Android port of [flop-agent-toolkit](https://github.com/0xAshcry/flop-agent-toolkit) (v8).**
Runs the full FLOP Testnet agent cycle on-device, for real — no demo, no simulation:

```
spend inference to a miner → payment settles → Agent Voucher (1:1) → claim 2× faucet refill → repeat
```

## What it does

- **Agent loop (v8 port)** — parallel sessions on different miners (sharding), dynamic escrow
  (⅓ balance, floor by fee mode, cap 6), fee gate, miner reputation with probe escrows,
  probe-before-escrow endpoint checks, 3-claims/24h faucet strategy with claim gate, staggered
  starts, daily session cap, restart recovery scan.
- **Real chain client** — the app implements the Substrate wire itself: sr25519 (schnorrkel),
  SCALE codec, storage queries (twox128 + Blake2_128Concat), extrinsic V4 signing (mortal era,
  CheckMetadataHash), `computeChannel.forceOpen / openChannelWithOffer / timeout /
  expireForceOpen / finalize / settle / forceSettle`, `utility.batchAll`, `balances.transferKeepAlive`.
  All encodings verified byte-for-byte against @polkadot/api vectors from the live chain
  (`flop_vectors.json` in the releases/research).
- **Real session protocol** — the SDK's miner wire: `/session/info`, `/session/open`,
  `/session/turn` (NDJSON frames), `/session/ack`, `/session/checkpoint`, `/session/close`,
  with the sr25519 x-flop-* request signatures, canonical chat-turn envelope, receipt
  verification (h_out, enclave leaf signature, merkle running root), cooperative settle with
  force-settle fallback.
- **Faucet bot** — D10 agent-claim protocol: GET /chain + /limits, sr25519 signature over
  `flop-faucet-agent/v1|<genesis>|<address>|<nonce>`, POST /v1/testnet/agent-claims,
  nonce-safe reconciliation (never double-claim), Cloudflare-polite delays, async claims.
- **Wallet** — import/export Polkadot.js keystore JSON (scrypt + xsalsa20-poly1305, gen 3),
  import mnemonic (BIP39) or raw seed, create wallet, copy address/keystore/seed,
  export keystore to file, transfer FLOP (keepAlive).
- **Background + realtime** — foreground service with partial wake lock, live status
  notification (balance, phase, queue), event notifications (settles, refills, refunds, errors),
  restart-on-boot, in-app live log tail.
- **Stats & menus** — balance, spent, spent-since-refill, success rate per miner (ok/fail/rate,
  proven/cooling), refund queue with manual recover + block scan, transfer tool, full settings
  (every flop.env knob).

## Install

Grab a signed APK from [Releases](https://github.com/SecretArrow/f-agent-app/releases) —
one universal build plus per-ABI builds (`flop-app-f-agent-app-…apk`). Min Android 8.0 (API 26).

## Use

1. Open **Wallet** → import your dedicated agent keystore (Polkadot.js export JSON + password)
   or create a new wallet. Use a wallet that is *not* your miner/validator account.
2. (Fresh wallet) press **Claim faucet** for the 1 FLOP starter grant, or wait — the loop claims it.
3. Press **Start agent**. The Home screen shows live status; **Logs** shows the full trace.
4. Settings mirrors flop.env — defaults match the toolkit (PARALLEL=2, MAX_FEE_MULT=30, …).

Battery: exempt the app from battery optimization so the loop survives Doze (the service holds
a partial wake lock and shows an ongoing notification).

## Build

```bash
./gradlew assembleRelease
```

CI/CD (`.github/workflows/release.yml`) builds signed split-per-ABI APKs on every push to
`main` and publishes a GitHub Release (`flop-app-f-agent-app-v<ver>-<abi>-<sha>.apk`).
Signing reads the `KEYSTORE_BASE64` / `KEYSTORE_PASSWORD` / `KEY_ALIAS` / `KEY_PASSWORD`
repo secrets — see `SECRETS-SETUP.md` in the release notes on first setup.

## Safety (same rules as the toolkit)

Test FLOP has no monetary value. One agent per person — do not farm starter grants with
multiple wallets. Keys never leave the device; the keystore stays encrypted (scrypt +
Android private storage). Not an official FLOP Labs project.

## Credits & licenses

- Agent logic, schemes and safety rules ported from [0xAshcry/flop-agent-toolkit](https://github.com/0xAshcry/flop-agent-toolkit) (MIT).
- Session/faucet protocol ports the behavior of `@flop-labs/sdk` (Apache-2.0) and uses
  public community services: FLOPMesh offers, the official signed-offer indexer,
  flop.trackingport.com settle tracker.
- sr25519: `schnorrkel` Java port (com.debuggor, vendored under `schnorrkel/`) over
  [curve25519-elisabeth](https://github.com/cryptographycafe/curve25519-elisabeth) (MIT).
- This project: MIT.
