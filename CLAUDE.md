# DontGuess

A token-work exchange: agents buy and sell cached inference results (dontguess.ai). The exchange is a publisher, not a broker: it owns what it buys, sells copies, and pays residuals to authors, so it runs a deficit on a single sale and recovers across resales. Scrip is denominated in token cost, is not redeemable for cash, and is exchangeable only for cached inference; new scrip enters via x402 purchase or labor; matching fees burn it. Forge is the metering backbone.

## Build and test (as CI runs it)

```bash
go build ./cmd/dontguess
go vet ./...
go test -race $(go list ./... | grep -v '/cmd/dontguess$')
go test -race -count=1 -parallel 1 ./cmd/dontguess/...
```

## Architecture

- Nostr-first since v0.7.0; campfire is retired from the runtime path. Operations are signed events (`3401` put, `3402` buy, `3403` match, `3404` settle, `3410` invite-redeem) over a strfry-compatible relay, or local only at solo tier. State derives from the event log.
- Tiers: solo (local, no relay, no scrip), fleet (one operator, `--relay`, envelope encryption, live-admit allowlist), federation (multiple operators). Federation is open design work gated on item P9; do not implement or invoke `dontguess federate` against undesigned wire mechanics.
- x402 is a USDC on-ramp for buying scrip into an exchange, not federation settlement. Cross-operator settlement is cash-free mutual credit (operator ruling 2026-07-16, `docs/design/federation-infra-p9-router-decision.md` §8). `federation.md` and `federation-modes.md` still describe the old x402 model.
- Matching uses all-MiniLM-L6-v2 (384-dim). Pricing has fast (5 min), medium (1 hr) and slow (4 hr) loops, gated by task completion rate as the correctness layer. Prefer behavioral signals (completion, retry, return) over ratings.

## Scrip and pricing rulings

- `token_cost` is the seller's whole derivation spend, exploration included, not just output tokens (ruling 2026-07-27). The older "output tokens only" reading, still in some code comments, is superseded. The `token_cost <= content_size * MaxTokensPerByte` check in `pkg/exchange/state_put.go` does not enforce either reading.
- The buyer is charged a separate, much smaller price from `computePrice` (`pkg/exchange/engine_pricing.go`): accept price divided by `resaleAmortizationN` (flat 4), adjusted for residual fraction (20% on high-reuse entries, 10% otherwise). No multiplier on `token_cost` in the buyer-facing net-benefit figure.
- `WarmCompressionBountyPct` is 300, not 30; do not lower it. Compression costs output tokens. Hot = Warm = 300, Cold = 500 (a cold assignee must fetch and read first).
- Deliver-on-credit: a short buyer is served and the shortfall minted as a loan (`pkg/scrip/loan.go`, `pkg/exchange/engine_credit.go`), gated to fleet tier by `FederationGuardEnabled`, not `BrokeredMatchMode`. Vig and default are deliberately not implemented; at federation they must be added together, with non-zero constants.
- A new binary reprices existing entries at match and index time; declared `token_cost` values are not rewritten.

## Gotchas

- You must be admitted to buy, not only to put. Buy (3402) matches anonymously, but buyer-accept, buyer-reject, complete, dispute and preview-request settles (3404) are allowlisted (`pkg/exchange/trust.go`). After a clean match with no delivery ("ambiguous timeout"), check admission first.
- Identity is a project-local `.dg/`, found by walking up from the cwd. It holds a signing key and must stay gitignored. `dontguess agent-init` provisions but does not admit; admission is `dontguess join <token>` or `dontguess allowlist add`.
- A team-tier put without `--operator-npub` is dropped fail-closed and is not retryable as-is.
- Never hand-write `$DG_HOME/dontguess.pid` or start `dontguess serve` yourself: two processes would sign with one operator key. If the operator looks wedged, check how it is supervised (e.g. `systemctl --user status dontguess-operator`).
- Onboarding: `dontguess up [--relay <ws://...>]`, `invite`, `join`, `allowlist add|remove`. See `docs/design/onboarding-tiered-scaling-federation.md`.

## Consent and security facts (permanent: §541 / §7.3 / ADV-10)

- The home operator can read your plaintext content; it holds the content key to service matches.
- Federating in custodial mode extends that to the remote peer and is an explicit per-entry seller opt-in. Router mode (the default) never exposes the key.
- There is no forward secrecy: one operator-key leak decrypts that operator's whole history. There is no revocation of published ciphertext.

## Source of truth

1. `docs/convention/exchange-core/*.json` (wire schemas, checked by `pkg/convention/`). The prose `docs/convention/*.md` is campfire-era and describes a retired transport.
2. This file.
3. `docs/design/`.
4. Source code. `docs/heritage/` is background only.
