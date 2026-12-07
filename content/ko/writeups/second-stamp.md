---
title: "Second Stamp — 발행은 장부를, 상환은 리저브를 본다"
date: 2026-12-05
tags: ["blockchain", "sui", "move", "defi", "upgrade", "accounting"]
categories: ["Cyber Apocalypse 2026"]
summary: "AUM은 포지션 장부값을 세는데 출금은 풀 리저브를 지급한다. 여기에 버전 게이팅이 작동하지 않아 회계 규칙을 골라 쓸 수 있다."
translationKey: "second-stamp"
---

## 개요

Sui Move로 작성된 문제이고, 패키지가 일곱 개 묶여 있다.

```
claim_marks        PALE_WAX(18), GOLD_FLECK(6), CLAIM_MARK(9) 세 코인
old_counter        bin 기반 AMM
travel_counter     sqrt price 기반 AMM
witness_oracle     가격 오라클
sharehouse v1/v2/v3  금고 로직. 업그레이드된 세 버전이 모두 체인에 남아 있다
setup              배포·초기화·승리 판정
```

승리 조건은 금고가 들고 있는 자산을 네 군데에서 모두 한도 아래로 내리는 것이다.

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

한도는 `RESIDUAL_LIMIT_A = 2.5e16`, `RESIDUAL_LIMIT_B = 1e8`이고, 버퍼와 수수료, 두 풀의 포지션까지 여덟 개 값이 전부 걸려야 한다.

## 1. 서로 다른 회계 모델의 풀 두 개

먼저 눈에 걸리는 건 두 풀이 같은 종류가 아니라는 점인데, `diff`를 떠 보면 변수 이름부터 다르다.

```
old_counter       active_bin, lower_bin/upper_bin, principal_a/b, accounted_a/b
travel_counter    sqrt_price_q64, tick_lower/upper, liquidity
```

old_counter는 Liquidity Book 계열의 bin 기반이고 travel_counter는 Uniswap V3 계열의 sqrt price 기반이다. 하나의 금고가 회계 모델이 다른 두 풀에 포지션을 들고 있으면서, 그 둘을 하나의 AUM 식으로 합산한다.

단위가 다른 두 장부를 더하려면 어딘가에서 환산을 해야 하는데, 그 환산이 들어가는 자리마다 틈이 생긴다. 이 문제가 거기서 출발한다.

## 2. 발행과 상환이 다른 변수를 본다

먼저 발행 쪽, AUM을 계산하는 함수를 보자.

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

old_counter의 `accounted_a/b`, travel_counter의 유동성에서 계산한 금액, 그리고 버퍼 세 가지를 더하는데, 앞의 둘은 포지션 장부값이다. 풀이 실제로 들고 있는 코인이 아니라, 포지션이 그만큼의 가치를 갖는다고 기록해 둔 숫자다.

상환 쪽으로 가면 지급 근거가 달라진다.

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

둘 다 `pool.reserve_*.value()`에 비율을 곱해 지급하고, 장부(`principal`·`accounted`·`liquidity`)는 그와 별개로 줄어든다. 얼마를 받을지는 리저브가 정하고 몇 퍼센트를 받을지는 장부가 정하는 구조인데, 두 값이 같은 것을 가리켜야 한다는 조건이 코드 어디에도 없다.

초기값을 넣어보면 차이가 드러난다.

```
            AUM이 세는 값        풀이 들고 있는 리저브
old_counter   8.7e16              1e18                    11.5배
travel        166,666             1.4e19                  8.4e13배
```

travel 쪽 166,666은 유동성 1e6에서 계산된 값이다.

```
amounts_from_liquidity(L=1e6, sqrt_lower=Q64, sqrt_price=2·Q64, sqrt_upper=3·Q64)

base  = (1e6 × (3Q64 - 2Q64) / 3Q64) × Q64 / 2Q64 = (1e6/3)/2 = 166,666
quote = 1e6 × (2Q64 - Q64) / Q64                  = 1e6
```

AUM은 travel 포지션을 base 166,666으로 세는데 그 풀의 리저브에는 1.4e19가 들어 있어서, 8.4e13배 차이가 난다. LP 지분 1%만 확보하면 AUM 기준으로는 거의 아무 가치도 내지 않고 travel 리저브의 1%를 받아가게 된다.

`amounts_from_liquidity`에 넘기는 sqrt price가 풀에서 읽어온 값이 아니라 `36_893_488_147_419_103_232`, 즉 2·Q64 하드코딩이라는 점도 눈여겨볼 만하다. 풀 가격을 움직여도 AUM의 travel 기여분은 변하지 않으니 가격 조작은 아예 통하지 않고, 그래서 공격 지점이 리저브 쪽 하나로 좁혀진다.

## 3. 버전 게이팅이 작동하지 않는다

두 번째 층은 버전이다.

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

`version`은 1로 생성되고 `set_version`은 한 번도 호출되지 않는다. 비교가 `<=`이니 v1·v2·v3 로직 패키지의 `assert_supported`가 전부 통과한다.

이게 왜 공격 경로가 되는지는 Sui의 패키지 업그레이드 방식과 함께 봐야 보인다. Sui에서 패키지를 업그레이드하면 새 주소에 새 패키지가 올라가고, 이전 버전은 자기 주소에 그대로 남아 계속 호출된다. 지워지거나 가려지는 게 아니라서, 공유 객체(`Sharehouse`, `GlobalConfig`, `Versioned`)를 어느 버전의 함수에 넘길지는 호출자가 고르게 된다.

`Versioned`가 그걸 막으려고 있는 장치인데 버전을 올리지 않았으니 아무것도 막지 못한다. 지원하는 버전인지만 묻고, 한 버전만 일관되게 쓰는지는 묻지 않는 구조다.

문제 설명의 "일부 청구가 전혀 다른 규칙으로 심사된다"가 이걸 가리킨다. `v3/sources/sharehouse/legacy.move`를 가리키는 것처럼 읽히지만, 그 파일은 네 함수 전부가 `abort`하는 낚시다.

```move
module sharehouse::legacy;

public fun add_liquidity_bid_ask() { abort EDeprecatedLegacyPath }
public fun open_position_bid_ask() { abort EDeprecatedLegacyPath }
public fun add_old_counter_liquidity() { abort EDeprecatedLegacyPath }
public fun close_old_counter_position() { abort EDeprecatedLegacyPath }
```

문제가 말한 "다른 규칙"은 모듈이 아니라 버전이었던 셈이다.

## 4. v2의 회계가 붕괴하는 두 가지 이유

버전을 고를 수 있다면 어느 쪽이 유리한지 보자. v2의 `calculate_aum`은 v3와 두 군데가 다르다.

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

bin 선택 함수가 다르고 base를 quote로 환산하는 함수가 다르다. 그리고 v2 식에는 travel이 아예 들어가지 않는다.

### bin 선택 — 스케일이 섞였다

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

오라클 가격은 2.5e9로 고정되어 있으니 그대로 넣어보면 이렇게 된다.

```
price_to_quote_q10(2.5e9) = 2.5e9 / 1e8 = 25
inverse_quote_q10         = 1e20 / 25   = 4e18
4e18 >= 1.01e10           → 101
```

비교 대상인 경계값은 1e10 스케일인데 계산된 값은 1e18 스케일이라, 어떤 가격을 넣어도 결과가 101로 고정된다. 함수 이름은 `inverse_quote_q10`인데 실제 결과는 Q10이 아니다.

v3의 `bounded_bin_from_price`는 같은 가격에서 정상 동작한다.

```move
public fun bounded_bin_from_price(price_e6: u64): u32 {
    if (price_e6 > REFERENCE_PRICE_E6 + MAX_DEVIATION_E6) { 101 }
    else if (price_e6 + MAX_DEVIATION_E6 < REFERENCE_PRICE_E6) { 99 }
    else { 100 }
}
```

기준가 2.5e9에 허용 편차가 2.5e7이니 2.5e9는 `100`으로 떨어진다. 그래서 같은 상태를 두 버전이 다르게 판정하게 된다.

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

포지션이 `lower_bin = upper_bin = 100`이라, v3는 범위 안이니 `principal + ACCRUED_FEE`를 쓰고 v2는 101이 상한을 넘으니 유지 마진으로 붕괴한다. 8.7e16이던 값이 1e12가 된다.

편차 검사는 그대로 통과한다. `allowed_deviation_bins`가 1이고 풀의 `active_bin`이 100이라 `|101 - 100| = 1`이 되는데, 딱 한 칸만 벗어나도록 맞춰 둔 값이다.

### 환산 — 곱하기 전에 자른다

두 번째 차이는 눈에 덜 띈다.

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

스케일은 둘 다 1e18이고 `1e12 × 1e6 = 1e18`이니 수식상으로는 같은데, 다른 건 자르는 시점이다. v2는 곱하기 전에 base를 1e12로 나누고 그게 정수 나눗셈이라서, 1e12 미만의 base는 아예 0으로 집계된다.

bin 버그와는 독립적인 두 번째 붕괴 요인이다. bin 버그가 포지션을 1e12로 내리고 나면, 이 절단이 남은 버퍼까지 지운다.

### 두 하한

두 효과를 합치면 AUM 하한이 이렇게 갈린다.

```
v2   base_value_in_quote(1e12 + 버퍼, 2.5e9) + (1 + 버퍼)
     버퍼가 1e12 아래로 내려가면
     (1e12/1e12) × 2500 + 1 = 2,501

v3   accounted는 principal이 0으로 수렴해도 ACCRUED_FEE가 매번 더해진다
     7e15 × 2.5e9 / 1e18  +  1.75e7  +  1e6(travel quote)
     = 1.75e7 + 1.75e7 + 1e6 = 3.6e7
```

약 14,000배 차이가 난다. v3만 쓰면 AUM이 3.6e7 아래로 내려가지 않고 그만큼의 잔여가 라운드마다 남아서 승리 조건에 닿지 못한다. 실제로 v3 단독으로 여섯 라운드를 돌려도 판정을 통과하지 못했다.

미수 수수료를 원금과 별개로 항상 존재하는 값으로 모델링해 둔 탓에, 원금을 전부 빼내도 장부에는 7e15가 남는다. 수렴을 막는 게 계산 버그가 아니라 모델링이라는 점이 재미있다.

## 5. v3를 버릴 수도 없다

그렇다고 v2만 쓸 수는 없는데, travel 풀에서 뺄 수 있는 경로가 v3에만 있기 때문이다.

v3의 출금은 영수증에 프로필 번호를 박는다.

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

그리고 travel 레그가 프로필 3을 요구한다.

```move
public fun withdraw_travel_counter(...) {
    assert_receipt(house, receipt);
    assert!(receipt.withdrawal_profile == 3, EUnsupportedWithdrawalProfile);
    assert!(!receipt.secondary_done, EAlreadyProcessed);
    let (base_coin, quote_coin) = travel_counter::pool::remove_share(...);
    ...
}
```

여기까지는 평범한데, 완료 조건이 함정이다.

```move
assert!(old_counter_done && (withdrawal_profile != 3 || secondary_done) && fees_done && rewards_done && buffer_done, EPendingPositions);
```

`withdrawal_profile != 3`이면 괄호 안이 `secondary_done`과 무관하게 참이 되어버린다. 프로필 1로 시작하면 travel 레그를 건드리지 않고도 출금이 끝까지 완료되는데, 정작 `withdraw_travel_counter`는 프로필 1을 거부한다.

프로필 1로는 travel에 닿을 방법이 아예 없으면서 에러도 나지 않는다. 출금은 성공하고 코인도 받지만 가장 큰 풀만 건드리지 못한 상태로 끝난다. 성공처럼 보이는 실패라 이 문제에서 가장 빠지기 쉬운 자리이기도 하다.

v2 쪽은 더 분명해서, `new_receipt`가 `secondary_done: true`로 영수증을 만들고 `withdraw_travel_counter` 함수 자체가 없다. v2는 travel의 존재를 모른다.

정리하면 이렇게 갈린다.

```
v2    AUM을 낮게 계산한다          travel에서 뺄 수 없다
v3    travel에서 뺄 수 있다        AUM을 높게 계산한다
```

결국 둘을 섞어야 한다. 회계는 v2로 돌리고 출금은 v3의 프로필 3으로 받는다.

## 6. 수치 추적

수치를 따라가기 전에 수수료 설정부터 확인해두자.

```move
protocol_fee_bps: 0,
withdraw_fee_bps: 0,
aum_safety_margin_ppb: 10_000,   // 분모 1e9 → 배율 1.00001
```

입출금 수수료가 0이라 라운드를 반복해도 누수가 없고, 안전 마진도 1.00001배라 사실상 없는 셈이다.

### 1라운드

```
v2 AUM
  포지션     bin 101 → (1e12, 1)
  버퍼       2e16 wax, 1e6 gold
  base 환산  (2.0001e16 / 1e12) × 2500 = 50,002,500
  quote      1 + 1e6 = 1,000,001
  AUM        51,002,501

입금 (플레이어 초기 자산)
  1e15 wax → 2.5e6,  1e6 gold → 1e6,  합 3.5e6
  LP 지분 = 3.5e6 / (51,002,501 + 3.5e6) = 6.42%

회수
  travel   6.42% × 1.4e19 = 8.99e17
  old      6.42% × 1e18   = 6.42e16
  버퍼·수수료·리워드 지분
  합계 ≈ 9.6e17  /  투입 1e15  =  900배대
```

v2 없이 v3 AUM(4.87e8)으로 같은 계산을 하면 지분이 0.71%, 회수가 1.07e17로 107배가 나온다. 돈은 벌리지만 AUM 하한 때문에 잔여가 수렴하지 않는다.

### 라운드가 세 번인 이유

입금한 코인은 버퍼로 들어간다.

```move
sharehouse::join_base_buffer(house, base_payment);
sharehouse::join_quote_buffer(house, quote_payment);
```

버퍼는 AUM에 집계되지만 v2에서는 1e12 단위로 잘려 들어가고, 지급은 리저브 비율로 나간다. 그래서 라운드마다 보유액이 커지고 다음 라운드의 지분도 같이 커진다. 6.42%에서 시작한 지분이 라운드가 지날수록 눈에 띄게 올라간다.

travel 리저브 1.4e19를 한도 2.5e16 아래로 내리려면 560배 감소가 필요한데, 이 비율 상승으로 세 라운드에 들어간다.

`TRAVEL_COUNTER_SEED_WAX = 1.4e19`라는 값도 여기까지 와서야 이해가 된다. 오버플로를 유도하는 미끼가 아니라, 전량 회수한 금액이 `u64::MAX`(1.8447e19)에 담기도록 잡아 둔 상한이었다.

### 쓰지 않은 가속기

`flash.move`가 AUM을 한 번 더 떨어뜨릴 수 있다.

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

대출 금액이 2e16으로 고정되어 있는데 이건 `SHAREHOUSE_BUFFER_WAX`와 같은 값이라, 버퍼 전액을 빌리게 되어 있다. 그리고 `calculate_aum`은 `outstanding_flash_base`를 차감하지 않는다. 버퍼에서 2e16이 빠져나가는데 채권은 집계되지 않으니 AUM이 그만큼 통째로 줄어든다.

```
대출 후 v2 AUM = (1e12/1e12) × 2500 + 1 + 1e6 ≈ 1,002,501
```

5.1e7이던 AUM이 1e6으로 떨어지고, 1라운드 지분이 6.42%에서 약 78%로 올라가니 라운드를 한 번 줄일 수 있다. 플레이어에게 KEEPER 역할이 주어진 이유가 이것이고, `check_keeper`를 쓰는 곳도 이 함수 하나뿐이다.

영수증에 `drop`이 없어 같은 트랜잭션 안에서 `repay_flash_loan_base`로 갚아야 한다. 수수료는 9bps다.

최종 풀이에는 들어가지 않았다. 폐기된 SDK 스크립트에는 플래시 론 경로가 있고, 라운드마다 플래시를 먼저 시도해 실패하면 일반 경로로 떨어지는 구조였는데, 그 스크립트가 애초에 체인에 붙지 못해 실행된 적이 없다. CLI로 다시 쓸 때는 세 라운드로 충분해서 옮기지 않았다.

## 7. 실행 — PTB 한 트랜잭션

Sui의 Programmable Transaction Block은 여러 move call을 묶고 반환값을 다음 호출에 넘길 수 있어서, 라운드 하나가 트랜잭션 하나로 끝난다.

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

이 중 두 줄만 보면 된다.

```
--move-call $V2::accounting::refresh_aum ...
--move-call $V3::accounting::deposit ...
```

`refresh_aum`이 `last_aum`을 공유 객체에 써두고 `deposit`이 그 값을 분모로 읽는다. 패키지 주소가 서로 다른데도 막는 게 아무것도 없다.

EVM이라면 이 흐름을 위해 공격 컨트랙트를 배포해야 하는데, Sui에서는 트랜잭션 빌더가 그 역할을 대신한다. 중간 상태가 외부에 노출되는 순간이 없으니 불일치를 관측하거나 되돌릴 틈도 없다.

이후 라운드는 직전 라운드에서 받은 코인 객체를 입금에 넣어 같은 묶음을 반복한다.

## 8. 환경 세팅과 트러블슈팅

Sui와 Move를 처음 다뤄봐서 문제 분석보다 환경 세팅에 시간을 더 썼다.

### SDK가 붙지 않았다

처음에는 `@mysten/sui`로 스크립트를 쓰려고 했는데, 문제 서버의 RPC가 gRPC만 서빙하고 있었다. SDK는 JSON-RPC를 `POST /`로 보내니 404가 돌아오는데, `sui` CLI는 같은 엔드포인트에 멀쩡히 붙는다.

같은 노드인데 클라이언트에 따라 되고 안 되니 원인을 찾는 데 시간이 걸렸다. 결국 CLI의 PTB로 전부 처리했고, 실패한 SDK 시도는 기록으로 남겨뒀다. 플래시 론 경로가 들어 있는 것도 그 쪽이다.

낯선 체인을 만났을 때는 공식 SDK부터 꺼내지 말고 CLI가 붙는지 먼저 확인하는 게 빠르다. CLI가 되면 PTB로 못 할 일이 거의 없다.

### 키와 환경 전환

문제 인스턴스가 플레이어 주소와 개인키를 API로 내려주니, CLI에 심고 활성 주소를 바꿔줘야 한다.

```bash
sui keytool import "$PKEY" ed25519
sui client switch --env ss2
sui client switch --address $ME
```

`--env`는 미리 등록해 둔 네트워크 별칭이다. 기본 환경이 그대로면 호출이 메인넷이나 로컬로 나가므로, 이걸 빼먹으면 엉뚱한 곳에 트랜잭션을 던지게 된다.

### 가스 예산

`--gas-budget`에 30억을 넣었다. move call 열 개를 한 PTB에 묶으면 기본값으로는 부족한데, 예산이 모자라면 실행 전 단계에서 거부되므로 크래시가 아니라 조용한 실패로 나타난다.

### 객체 식별

Sui는 계정 잔고가 아니라 객체 단위로 움직이니, 다음 라운드에 쓸 코인도 객체 ID로 지정해야 하는데 그 ID가 라운드마다 새로 생긴다.

```bash
ids(){ sui client objects 2>&1 | grep -B3 "$1" | grep objectId | grep -oE '0x[0-9a-f]{64}' | head -1; }
bash r2.sh $(ids pale_wax) $(ids gold_fleck)
```

코인 타입 이름으로 역추적해 ID를 뽑는 방식으로 돌렸다. 깔끔하지는 않지만 라운드가 세 번뿐이라 이 정도로 충분했다.

### 공유 객체와 Clock

PTB에서 `@0x6`은 시스템 Clock 객체라서, `assert_acceptable(oracle, clock)`처럼 시간을 보는 함수에 넘겨줘야 한다. 자주 쓰니 주소를 외워두면 편하다.

금고와 설정, `Versioned`, 두 풀, 오라클은 모두 공유 객체라 누구나 참조로 넘길 수 있다. 소유권이 없으니 내 것이 아니라서 못 건드린다는 제약도 없고, 접근 통제가 전부 모듈 안의 `assert`에 달려 있다. 이 문제의 취약점도 결국 거기서 나왔다.

## 짚어둘 점

지급 근거와 집계 근거가 다른 변수라는 게 이 문제의 핵심이다. AUM은 포지션 장부값을 보고 출금은 풀 리저브를 보는데, travel 쪽에서 그 차이가 8.4e13배까지 벌어진다. 두 값이 같아야 한다는 조건이 코드 어디에도 강제되어 있지 않다.

버전 게이팅은 지원 여부만 확인한다. `assert_supported`가 `<=`이고 `set_version`이 호출되지 않아 세 버전이 모두 살아 있는데, Sui에서 구버전 패키지가 자기 주소로 남는다는 성질과 맞물려 한 트랜잭션 안에서 버전을 섞을 수 있게 된다. 업그레이드 가능한 프로토콜을 감사할 때 현재 버전이 안전한지보다 과거 버전이 아직 호출 가능한지를 먼저 봐야 한다는 쪽으로 읽힌다.

수치 버그는 두 겹이다. bin 선택의 스케일 불일치(1e10 경계에 1e18 값)와 환산의 선절단(1e12 미만이 0) 중 하나만 있어도 회계가 흔들리는데, 둘이 겹쳐서 AUM이 14,000배 낮아진다.

낚시가 세 개인데 층이 다르다. `legacy.move`는 네 함수 전부 abort라 바로 드러나고, 오라클은 한 겹 더 들어가 있다. `update_price`가 권한 검사 없이 공개되어 있어 가격을 바꿀 수 있어 보이지만, 등록된 `PriceInfoObject` 하나에서만 값을 복사해 오고(`EWrongPriceObject`로 ID가 고정되어 있다) 그 객체에는 `price_e6`를 바꾸는 함수가 없다. 호출은 성공하는데 값은 2.5e9에서 움직이지 않는다. 플래시 론은 진짜로 동작하는 가속기인데 필수가 아니다. 되는 것처럼 보이고 안 되는 것과 되지만 필요 없는 것을 갈라내는 데 시간이 든다.

성공처럼 보이는 실패도 하나 있다. `begin_withdraw`(프로필 1)는 travel 레그를 건너뛰고도 정상 완료되는데, 완료 조건의 `(withdrawal_profile != 3 || secondary_done)`이 프로필 1에서 항상 참이기 때문이다. 에러가 나지 않으니 출금은 됐는데 왜 금액이 적은지에서 한참 헤맬 수 있다.

마지막으로 `ACCRUED_FEE`가 수렴을 막는 구조도 기억해둘 만하다. 미수 수수료를 원금과 독립적인 상수로 모델링해서, 원금을 전부 빼내도 장부에 7e15가 남는다. 돈을 버는 것과 승리 조건을 만족시키는 것이 다른 문제였다.

---

전체 코드: [ctf-writeups/2026-cyber-apocalypse/second-stamp](https://github.com/wjddml/ctf-writeups/tree/main/2026-cyber-apocalypse/second-stamp)
