---
title: "Second Stamp — Minting Reads the Book, Redeeming Reads the Reserve"
date: 2026-12-05
tags: ["blockchain", "sui", "move", "defi", "upgrade", "accounting"]
categories: ["Cyber Apocalypse 2026"]
summary: "AUM counts position book values while withdrawals pay out of pool reserves. On top of that, version gating never engages, so you get to pick which accounting rules judge you."
translationKey: "second-stamp"
---

## Overview

A Sui Move challenge. Seven packages in one bundle.

```
claim_marks        three coins: PALE_WAX(18), GOLD_FLECK(6), CLAIM_MARK(9)
old_counter        bin-based AMM
travel_counter     sqrt-price-based AMM
witness_oracle     price oracle
sharehouse v1/v2/v3  the vault logic. all three upgraded versions are still on chain
setup              deployment, initialization, win check
```

The win condition is to push everything the vault holds below a threshold, in four places at once.

```move
public fun is_solved(
    challenge: &DisputedMark,
    buffer_a: u64, buffer_b: u64,
    fee_a: u64, fee_b: u64,
    old_counter_a: u64, old_counter_b: u64,
    travel_counter_a: u64, travel_counter_b: u64,
    ctx: &TxContext,
): bool
```

The limits are `RESIDUAL_LIMIT_A = 2.5e16` and `RESIDUAL_LIMIT_B = 1e8`. All eight values — buffer, fees, and both pool positions — have to clear.

## 1. Two pools with different accounting models

The first thing that stands out is that the two pools aren't the same kind of thing. Diff them and even the field names differ.

```
old_counter       active_bin, lower_bin/upper_bin, principal_a/b, accounted_a/b
travel_counter    sqrt_price_q64, tick_lower/upper, liquidity
```

old_counter is bin-based, in the Liquidity Book family; travel_counter is sqrt-price-based, in the Uniswap V3 family. One vault holds a position in each, and sums the two into a single AUM figure.

That structure is the ground the whole challenge stands on. Code that adds two books in different units has to convert somewhere, and every conversion point is a seam.

## 2. Minting and redeeming read different variables

The minting side — the AUM calculation.

```move
public fun calculate_aum(...): u128 {
    let selected_bin = old_counter::pool::bounded_bin_from_price(price);
    old_counter::pool::check_pool_price_deviation(old_counter_pool, selected_bin);
    old_counter::pool::refresh_position_info_v2(old_counter_pool, ..., price);
    let (old_counter_base, old_counter_quote) = old_counter::pool::last_amounts(...);

    let (travel_counter_base, travel_counter_quote) = travel_counter::pool::amounts_from_liquidity(
        travel_counter::pool::liquidity(travel_counter_position),
        travel_counter::pool::sqrt_lower_q64(travel_counter_position),
        36_893_488_147_419_103_232,
        travel_counter::pool::sqrt_upper_q64(travel_counter_position),
    );

    let (buffer_base, buffer_quote) = sharehouse::buffer_amounts(house);
    math::base_value_in_quote_q18_floor(old_counter_base + travel_counter_base + buffer_base, price)
        + ((old_counter_quote + travel_counter_quote + buffer_quote) as u128)
}
```

Three terms: old_counter's `accounted_a/b`, an amount computed from travel_counter's liquidity, and the buffer. The first two are **position book values** — not coins the pool actually holds, but numbers recorded to say what the position is worth.

Look at the redeem side and the basis for payment is something else.

```move
// old_counter
public fun remove_liquidity_by_percent<A, B>(...) {
    let amount_a = mul_div_floor(pool.reserve_a.value(), numerator, denominator);
    let amount_b = mul_div_floor(pool.reserve_b.value(), numerator, denominator);
    position.principal_a = mul_div_floor(position.principal_a, denominator - numerator, denominator);
    position.accounted_a = mul_div_floor(position.accounted_a, denominator - numerator, denominator);
    ...
}

// travel_counter
public fun remove_share<A, B>(...) {
    let amount_a = mul_div_u64(pool.reserve_a.value(), numerator, denominator);
    let amount_b = mul_div_u64(pool.reserve_b.value(), numerator, denominator);
    position.liquidity = mul_div_floor(position.liquidity, ((denominator - numerator) as u128), (denominator as u128));
    ...
}
```

Both pay out a fraction of `pool.reserve_*.value()`. The book (`principal`, `accounted`, `liquidity`) shrinks separately. **How much you receive is set by the reserve; what percentage you receive is set by the book.**

Plug in the initial values and the gap shows.

```
            what AUM counts     what the pool holds
old_counter   8.7e16              1e18                    11.5x
travel        166,666             1.4e19                  8.4e13x
```

The 166,666 on the travel side comes out of a liquidity of 1e6.

```
amounts_from_liquidity(L=1e6, sqrt_lower=Q64, sqrt_price=2·Q64, sqrt_upper=3·Q64)

base  = (1e6 × (3Q64 - 2Q64) / 3Q64) × Q64 / 2Q64 = (1e6/3)/2 = 166,666
quote = 1e6 × (2Q64 - Q64) / Q64                  = 1e6
```

AUM counts the travel position as 166,666 of base while that pool's reserve holds 1.4e19. **A factor of 8.4e13.** That one line is the whole challenge: secure 1% of the LP and you pay what AUM treats as nearly nothing in exchange for 1% of the travel reserve.

One more thing worth noting. The sqrt price handed to `amounts_from_liquidity` is not read from the pool — it is `36_893_488_147_419_103_232`, that is 2·Q64, hardcoded. Move the pool price and AUM's travel term does not change. Price manipulation simply doesn't apply here, which narrows the attack surface down to the reserve side alone.

## 3. Version gating never engages

Now the second layer.

```move
const SUPPORTED_VERSION: u64 = 3;

public fun new(ctx: &mut TxContext): Versioned {
    Versioned { id: object::new(ctx), version: 1 }
}

public fun assert_supported(versioned: &Versioned) {
    assert!(versioned.version <= SUPPORTED_VERSION, EUnsupportedVersion);
}

public(package) fun set_version(versioned: &mut Versioned, new_version: u64) { ... }
```

`version` is created as 1 and `set_version` is never called. The comparison is `<=`, so `assert_supported` passes in the v1, v2 **and** v3 logic packages alike.

Why that becomes an attack path only makes sense alongside how Sui package upgrades work. Upgrading a package on Sui publishes the new package at a new address, and **the previous version stays at its own address, still callable.** It isn't deleted or shadowed. So which version's functions the shared objects (`Sharehouse`, `GlobalConfig`, `Versioned`) get passed to is the caller's choice.

The `Versioned` object exists to prevent exactly that, but since the version was never raised, it prevents nothing. **It asks "is this a supported version?" and never asks "are you staying on one version?"**

The challenge text's line about "some claims being judged by entirely different rules" points here. It reads like a pointer at `v3/sources/sharehouse/legacy.move` — where all four functions `abort`.

```move
module sharehouse::legacy;

public fun add_liquidity_bid_ask() { abort EDeprecatedLegacyPath }
public fun open_position_bid_ask() { abort EDeprecatedLegacyPath }
public fun add_old_counter_liquidity() { abort EDeprecatedLegacyPath }
public fun close_old_counter_position() { abort EDeprecatedLegacyPath }
```

The "different rules" were versions, not a module.

## 4. Two reasons v2's accounting collapses

If you can pick a version, which one helps? v2's `calculate_aum` differs from v3's in two places.

```move
// v2
let selected_bin = old_counter::pool::quote_bin_from_price(price);
...
math::base_value_in_quote(position_base + buffer_base, price) + ((position_quote + buffer_quote) as u128)

// v3
let selected_bin = old_counter::pool::bounded_bin_from_price(price);
...
math::base_value_in_quote_q18_floor(old_counter_base + travel_counter_base + buffer_base, price) + (...)
```

A different bin-selection function, a different base-to-quote conversion. And v2's expression has no travel term at all.

### Bin selection — mixed scales

```move
const QUOTE_RECIPROCAL_NUMERATOR: u128 = 100_000_000_000_000_000_000;  // 1e20
const QUOTE_BIN_BOUNDARY_Q10: u128 = 10_100_000_000;                   // 1.01e10

public fun price_to_quote_q10(price_e6: u64): u128 {
    (price_e6 as u128) / 100_000_000
}

public fun inverse_quote_q10(price_e6: u64): u128 {
    QUOTE_RECIPROCAL_NUMERATOR / price_to_quote_q10(price_e6)
}

public fun quote_bin_from_price(price_e6: u64): u32 {
    if (inverse_quote_q10(price_e6) >= QUOTE_BIN_BOUNDARY_Q10) 101 else 100
}
```

The oracle price is pinned at 2.5e9. Substituting:

```
price_to_quote_q10(2.5e9) = 2.5e9 / 1e8 = 25
inverse_quote_q10         = 1e20 / 25   = 4e18
4e18 >= 1.01e10           → 101
```

The boundary being compared against is on a 1e10 scale while the computed value is on a 1e18 scale. Any price lands somewhere near 4e18, so **it always returns 101.** The function is named `inverse_quote_q10` and its result is not Q10.

v3's `bounded_bin_from_price` behaves correctly at the same price.

```move
public fun bounded_bin_from_price(price_e6: u64): u32 {
    if (price_e6 > REFERENCE_PRICE_E6 + MAX_DEVIATION_E6) { 101 }
    else if (price_e6 + MAX_DEVIATION_E6 < REFERENCE_PRICE_E6) { 99 }
    else { 100 }
}
```

With a reference price of 2.5e9 and an allowed deviation of 2.5e7, a price of 2.5e9 is `100`.

So the two versions judge the same state differently.

```move
fun apply_accounting(position: &mut Position, selected_bin: u32, accounting_profile: u64) {
    if (selected_bin > position.upper_bin) {
        position.accounted_a = MAINTENANCE_MARGIN_A;   // 1e12
        position.accounted_b = MAINTENANCE_MARGIN_B;   // 1
    } else if (selected_bin < position.lower_bin) {
        position.accounted_a = MAINTENANCE_MARGIN_A;
        position.accounted_b = MAINTENANCE_MARGIN_B;
    } else {
        position.accounted_a = position.principal_a + ACCRUED_FEE_A;   // +7e15
        position.accounted_b = position.principal_b + ACCRUED_FEE_B;   // +1.75e7
    };
    ...
}
```

The position has `lower_bin = upper_bin = 100`. v3 is in range and uses `principal + ACCRUED_FEE`; v2's 101 is above the upper bound, so the position **collapses to the maintenance margin.** 8.7e16 becomes 1e12.

The deviation check still passes. `allowed_deviation_bins` is 1 and the pool's `active_bin` is 100, so `|101 - 100| = 1`. Off by exactly one bin, which is exactly what is allowed.

### Conversion — truncating before multiplying

The second difference is quieter.

```move
const BASE_TO_QUOTE_DECIMAL_FACTOR: u64 = 1_000_000_000_000;  // 1e12
const QUOTE_PRICE_SCALE: u128 = 1_000_000;                    // 1e6

// v2
public(package) fun base_value_in_quote(amount: u64, price_e6: u64): u128 {
    ((amount / BASE_TO_QUOTE_DECIMAL_FACTOR) as u128) * (price_e6 as u128) / QUOTE_PRICE_SCALE
}

// v3
public(package) fun base_value_in_quote_q18_floor(amount: u64, price_e6: u64): u128 {
    mul_div_floor(amount as u128, price_e6 as u128, 1_000_000_000_000_000_000)
}
```

The scale is 1e18 in both cases — `1e12 × 1e6 = 1e18` — so on paper they agree. What differs is **when the truncation happens.** v2 divides the base by 1e12 before multiplying, and it's integer division, so **any base below 1e12 counts as zero.**

This is a collapse mechanism independent of the bin bug. The bin bug drops the position to 1e12; the truncation bug erases whatever buffer is left.

### Two floors

Combine the two effects and the AUM floors split apart.

```
v2   base_value_in_quote(1e12 + buffer, 2.5e9) + (1 + buffer)
     once the buffer falls below 1e12:
     (1e12/1e12) × 2500 + 1 = 2,501

v3   accounted re-adds ACCRUED_FEE every refresh, even as principal converges to 0
     7e15 × 2.5e9 / 1e18  +  1.75e7  +  1e6 (travel quote)
     = 1.75e7 + 1.75e7 + 1e6 = 3.6e7
```

**About 14,000x apart.** Under v3 the AUM never drops below 3.6e7, and that much residual is left behind every round, so the win condition is never reached. Six rounds of v3-only runs did not pass the check.

It's worth dwelling on `ACCRUED_FEE` blocking convergence. Accrued fees are modeled as a constant independent of principal, so even after draining the principal entirely, 7e15 stays on the book.

## 5. But you can't drop v3 either

So use only v2? No — **the path that withdraws from the travel pool exists only in v3.**

v3's withdrawal stamps a profile number into the receipt.

```move
public fun begin_withdraw(...): WithdrawReceipt {
    versioned::assert_supported(versioned);
    new_receipt(house, config, lp, 1)
}

public fun new_withdraw_cert(...): WithdrawReceipt {
    versioned::assert_supported(versioned);
    new_receipt(house, config, lp, 3)
}
```

And the travel leg demands profile 3.

```move
public fun withdraw_travel_counter(...) {
    assert_receipt(house, receipt);
    assert!(receipt.withdrawal_profile == 3, EUnsupportedWithdrawalProfile);
    assert!(!receipt.secondary_done, EAlreadyProcessed);
    let (base_coin, quote_coin) = travel_counter::pool::remove_share(...);
    ...
}
```

So far so ordinary. The completion condition is the trap.

```move
assert!(old_counter_done && (withdrawal_profile != 3 || secondary_done) && fees_done && rewards_done && buffer_done, EPendingPositions);
```

If `withdrawal_profile != 3`, the parenthesized clause is **true regardless of `secondary_done`**. Start with profile 1 and the withdrawal runs to completion without ever touching the travel leg — while `withdraw_travel_counter` refuses profile 1.

**With profile 1 there is no way to reach travel, and no error either.** The withdrawal succeeds and you receive coins. You just never touched the largest pool. A success-shaped failure, and the easiest hole to fall into here.

v2 is blunter about it. `new_receipt` builds the receipt with `secondary_done: true` and there is no `withdraw_travel_counter` function at all. v2 does not know travel exists.

Lined up:

```
v2    computes a low AUM          cannot withdraw from travel
v3    can withdraw from travel    computes a high AUM
```

They have to be mixed. **Accounting from v2, withdrawal from v3's profile 3.**

## 6. Tracing the numbers

Check the fee configuration first.

```move
protocol_fee_bps: 0,
withdraw_fee_bps: 0,
aum_safety_margin_ppb: 10_000,   // denominator 1e9 → multiplier 1.00001
```

Deposit and withdrawal fees are zero, so repeating rounds leaks nothing. The safety margin is a 1.00001x multiplier, which is effectively nothing.

### Round 1

```
v2 AUM
  position     bin 101 → (1e12, 1)
  buffer       2e16 wax, 1e6 gold
  base term    (2.0001e16 / 1e12) × 2500 = 50,002,500
  quote term   1 + 1e6 = 1,000,001
  AUM          51,002,501

deposit (the player's starting assets)
  1e15 wax → 2.5e6,  1e6 gold → 1e6,  total 3.5e6
  LP share = 3.5e6 / (51,002,501 + 3.5e6) = 6.42%

recovered
  travel   6.42% × 1.4e19 = 8.99e17
  old      6.42% × 1e18   = 6.42e16
  plus shares of buffer, fees and rewards
  total ≈ 9.6e17  /  9.6e17 from an input of 1e15  =  roughly 900x
```

For reference, running the same calculation against v3's AUM (4.87e8) instead gives a 0.71% share and 1.07e17 recovered — **107x**. It makes money, but the AUM floor keeps the residuals from converging.

### Why it takes three rounds

The deposited coins go into the buffer.

```move
sharehouse::join_base_buffer(house, base_payment);
sharehouse::join_quote_buffer(house, quote_payment);
```

The buffer counts toward AUM, but under v2 it enters truncated to 1e12 granularity, while payouts track the reserve. So holdings grow every round and the next round's share grows with them, starting from 6.42%.

Cutting the travel reserve from 1.4e19 down under the 2.5e16 limit needs a 560x reduction, and that rising share gets there in three rounds.

`TRAVEL_COUNTER_SEED_WAX = 1.4e19` only makes sense at that point. It isn't bait for an overflow — it's a ceiling chosen so that the fully recovered amount still fits in `u64::MAX` (1.8447e19).

### The accelerator I didn't use

`flash.move` can drop the AUM one more notch.

```move
const FLASH_LOAN_FACILITY_BASE: u64 = 20_000_000_000_000_000;  // 2e16

public fun flash_loan_base(...) {
    versioned::assert_supported(versioned);
    config::check_keeper(config, ctx.sender());
    assert!(amount == FLASH_LOAN_FACILITY_BASE, EInvalidLoanAmount);
    let (buffer_base, _) = sharehouse::buffer_amounts(house);
    assert!(amount > 0 && amount <= buffer_base, EInvalidLoan);
    ...
    sharehouse::increase_outstanding_flash_base(house, required_repayment_base);
    (coin::from_balance(sharehouse::split_base_buffer(house, amount), ctx), receipt)
}
```

The loan amount is pinned at 2e16, which is the same value as `SHAREHOUSE_BUFFER_WAX`. You borrow **the entire buffer.**

And `calculate_aum` never subtracts `outstanding_flash_base`. 2e16 leaves the buffer while the receivable goes uncounted, so the AUM drops by that full amount.

```
v2 AUM after the loan = (1e12/1e12) × 2500 + 1 + 1e6 ≈ 1,002,501
```

5.1e7 becomes 1e6. Round 1's share goes from 6.42% to around 78%, which saves a round. This is why the player is granted the KEEPER role, and this function is the only place `check_keeper` is used.

The receipt has no `drop`, so it must be settled by `repay_flash_loan_base` inside the same transaction. The fee is 9 bps.

It never made it into the final solve. The abandoned SDK script does carry the flash-loan path — each round tries the flash variant first and drops to the plain one on failure — but that script never connected to the chain, so it never actually ran. By the time it was rewritten for the CLI, three rounds were enough that I didn't carry it over.

## 7. Execution — one PTB per round

Sui's Programmable Transaction Block bundles several move calls and passes return values into the next one. One round is one transaction.

```bash
sui client ptb --gas-budget 3000000000 \
  --move-call $SETUP::setup::claim @$CHAL --assign s \
  --move-call $V2::accounting::refresh_aum @$HOUSE @$VER @$OLD @$ORA @0x6 \
  --move-call $V3::accounting::deposit @$HOUSE @$CONF @$VER s.0 s.1 --assign lp \
  --move-call $V3::withdraw::new_withdraw_cert @$HOUSE @$CONF @$VER lp --assign ct \
  --move-call $V3::withdraw::process_old_counter @$HOUSE ct @$OLD \
  --move-call $V3::withdraw::withdraw_travel_counter @$HOUSE ct @$TRAV \
  --move-call $V3::withdraw::collect_position_fees @$HOUSE ct @$OLD @$TRAV \
  --move-call $V3::withdraw::collect_position_rewards @$HOUSE ct @$OLD @$TRAV \
  --move-call $V3::withdraw::process_buffer @$HOUSE ct \
  --move-call $V3::withdraw::complete_withdraw @$HOUSE ct --assign o \
  --transfer-objects "[o.0, o.1]" @$ME
```

Two lines are the whole thing.

```
--move-call $V2::accounting::refresh_aum ...
--move-call $V3::accounting::deposit ...
```

`refresh_aum` writes `last_aum` into the shared object and `deposit` reads it as the denominator. Different package addresses, and nothing stops it.

On an EVM chain this flow would need a deployed attack contract. On Sui the transaction builder plays that role. No intermediate state is ever externally visible, so there is no window in which the imbalance could be observed or corrected.

Later rounds feed the coin objects received from the previous round into the deposit and repeat the same bundle.

## 8. Environment setup and troubleshooting

If Sui and Move are new to you, the environment eats more time than the analysis. It did here.

### The SDK wouldn't connect

The first attempt was a script using `@mysten/sui`. The challenge server's RPC **served gRPC only.** The SDK posts JSON-RPC to `/`, which returned 404. The `sui` CLI connects to the same endpoint fine.

Same node, works from one client and not the other — that took a while to pin down. The conclusion was to do everything through the CLI's PTB, and the failed SDK attempt is kept as a record. It's also where the flash-loan path lives.

If there's a lesson: when the chain is unfamiliar, don't reach for the official SDK first — check whether the CLI connects. Once the CLI works, there's little a PTB can't do.

### Keys and environment switching

The challenge instance hands out the player address and private key over its API. They have to be loaded into the CLI and made active.

```bash
sui keytool import "$PKEY" ed25519
sui client switch --env ss2
sui client switch --address $ME
```

`--env` is a pre-registered network alias. Leave the default environment in place and the calls go to mainnet or localnet instead, so skipping this line throws transactions somewhere unintended.

### Gas budget

`--gas-budget 3000000000` — three billion. Ten move calls in one PTB won't fit the default. An insufficient budget is rejected before execution, so it surfaces as a quiet failure rather than a crash.

### Identifying objects

Sui works in objects, not account balances. The coins for the next round have to be named by object ID, and the IDs are new every round.

```bash
ids(){ sui client objects 2>&1 | grep -B3 "$1" | grep objectId | grep -oE '0x[0-9a-f]{64}' | head -1; }
bash r2.sh $(ids pale_wax) $(ids gold_fleck)
```

Pulling IDs by working backwards from the coin type name. Not elegant, but with three rounds it was enough.

### Shared objects and the Clock

`@0x6` in the PTB is the system Clock object, which has to be passed to anything that reads time, such as `assert_acceptable(oracle, clock)`. Worth memorizing the address.

The vault, the config, `Versioned`, both pools and the oracle are all shared objects, so anyone can pass them by reference. There is no ownership to block you — access control lives entirely in the `assert`s inside the modules. Which is where this challenge's vulnerability lives too.

## Notes

- **The basis for payment and the basis for accounting are different variables.** AUM reads position book values; withdrawal reads pool reserves. On the travel side that gap is 8.4e13x. Nowhere in the code is there anything forcing the two to agree.
- **Version gating only checks "supported."** `assert_supported` uses `<=` and `set_version` is never called, so all three versions stay alive. Combined with the fact that an old Sui package remains callable at its own address, versions can be mixed inside a single transaction. When auditing an upgradeable protocol, the first question isn't "is the current version safe?" but **"is an old version still callable?"**
- **The numeric bugs come in two layers.** A scale mismatch in bin selection (a 1e18 value against a 1e10 boundary) and a pre-multiplication truncation in the conversion (anything under 1e12 becomes zero). Either alone would unsettle the accounting; together they drop AUM by 14,000x.
- **There are three decoys, at different depths.** `legacy.move` aborts in all four functions, which is obvious immediately. The oracle sits a layer deeper — `update_price` is public with no permission check, so the price looks changeable, but it only copies from the single registered `PriceInfoObject` (`EWrongPriceObject` pins the ID) and that object has no function to change its `price_e6`. The call succeeds and the value never moves off 2.5e9. The flash loan is an accelerator that genuinely works but isn't required. Separating "looks like it works and doesn't" from "works but isn't needed" is where the time goes.
- **There is a success-shaped failure.** `begin_withdraw` (profile 1) completes while skipping the travel leg, because `(withdrawal_profile != 3 || secondary_done)` is always true for profile 1. No error is raised, so it's easy to spend a long time on "the withdrawal worked, why is the amount so small?"
- **`ACCRUED_FEE` is what blocks convergence.** Accrued fees are modeled as a constant independent of principal, so draining the principal entirely still leaves 7e15 on the book. Making money and satisfying the win condition turned out to be different problems.

---

Full code: [ctf-writeups/2026-cyber-apocalypse/second-stamp](https://github.com/wjddml/ctf-writeups/tree/main/2026-cyber-apocalypse/second-stamp)
