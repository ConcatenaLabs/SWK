use crate::bitcoin::hashes::hex::DisplayHex;

use super::*;

const USD: u64 = 100_000_000;
const INDEX: i128 = 100_000_000_000_000_000_000 << 32;

fn fill(market_id: u8, delta: i64, price: u64) -> Fill {
    Fill {
        market_id,
        delta,
        price,
        decimals: match market_id {
            7 => 4,
            2 | 8..=24 => 6,
            _ => 8,
        },
        role: Role::Taker,
        funding: 0,
    }
}

fn portfolio() -> Portfolio {
    Portfolio {
        state_seq: 0,
        state_time_s: 1798000000,
        min_seq_height: 123,
        trader: 1_000_000_000,
        reserve: 2_000_000_000,
        fees: 0,
        release_bond: 0,
        realized_pnl_usd: 0,
        aux: vec![],
        pledge: None,
        positions: vec![],
    }
}

fn step(fills: &[Fill]) -> Step<'_> {
    Step {
        time: 1798000001,
        height: 124,
        fills,
        aux_prices: &[],
        fee: minimum_fee(fills, 100).unwrap(),
    }
}

#[test]
fn signed_rounding_extremes() {
    for (n, d, want) in [
        (0, 1, 0),
        (1, 3, 0),
        (2, 3, 1),
        (3, 2, 2),
        (5, 2, 3),
        (i128::MAX, i128::MAX, 1),
    ] {
        assert_eq!(round_half_away(n, d), Ok(want));
        assert_eq!(round_half_away(-n, d), Ok(-want));
    }
    assert_eq!(round_half_away(i128::MIN, 1), Ok(i128::MIN));
    assert_eq!(round_half_away(i128::MIN, i128::MAX), Ok(-1));
    assert!(round_half_away(1, 0).is_err());
    assert!(round_half_away(1, -1).is_err());
}

#[test]
fn seeded_hedges_and_drifted_closes() {
    // First example for each scale from seed 2027010101.
    for (id, q, a, b, ma, mb, h, open_fee, close_fee) in [
        (
            1,
            -51293932454,
            6336877791157,
            14416456793846,
            25597535528,
            75614424545206,
            22546689942,
            6500867627,
            34097099707,
        ),
        (
            7,
            47269290536,
            8378832724327,
            39623259356760,
            2910391133493,
            30231365587479,
            -99956814464125,
            79212295679751,
            60436620020495,
        ),
        (
            2,
            27199778910,
            8370443113113,
            29520293116282,
            8552254772928,
            51190126267241,
            -771246413979,
            455348404110,
            789604026294,
        ),
    ] {
        let open = fill(id, q, a).cross_entry(b, Role::Taker, 0).unwrap();
        assert_eq!(open[1].delta, h);
        let close = [fill(0, -h, mb), fill(id, -q, ma)];
        assert_eq!(minimum_fee(&open, 100), Ok(open_fee));
        assert_eq!(minimum_fee(&close, 100), Ok(close_fee));
        step(&open).verify_cross(None).unwrap();
        step(&close).verify_cross(Some(&open)).unwrap();
        assert!(step(&close).verify_cross(None).is_err());
        let n = close[0].taker_notional().unwrap();
        let m = close[1].taker_notional().unwrap();
        assert_eq!(
            (n.min(m) + n.abs_diff(m)) / 100 * 2 / 10000,
            u128::from(close_fee)
        );
    }
}

#[test]
fn exact_ratio_pnl_at_both_signs_and_ties() {
    // Compare both expressions over a common denominator at arbitrary marks.
    for q in [-10001, -1, 1, 10001] {
        for (a, b, ma, mb) in [(1, 2, 3, 9), (33, 71, 100, 2), (400, 200, 101, 200)] {
            let hedge = btc_hedge(q, a, b, 8).unwrap();
            verify_btc_pnl(q, hedge, a, b, 8).unwrap();
            assert!(verify_btc_pnl(q, hedge + 1, a, b, 8).is_err());
            let (q, h) = (i128::from(q), i128::from(hedge));
            let (a, b, ma, mb) = (i128::from(a), i128::from(b), i128::from(ma), i128::from(mb));
            let continuous = q * (ma * b - a * mb);
            assert_eq!(q * ((ma - a) * b - a * (mb - b)), continuous);
            let discrete = (q * (ma - a) + h * (mb - b)) * b;
            assert!(2 * (discrete - continuous).abs() <= b * (mb - b).abs());
        }
    }
    assert_eq!(btc_hedge(1, 1, 2, 8), Ok(-1));
    assert_eq!(btc_hedge(-1, 1, 2, 8), Ok(1));
    assert_eq!(btc_hedge(1, 1, 3, 8), Ok(0));
    assert!(fill(1, 1, 1).cross_entry(3, Role::Maker, 0).is_err());
}

#[test]
fn hedge_and_fee_bounds() {
    let q = LIMIT as i64;
    assert_eq!(btc_hedge(q, LIMIT, LIMIT, 8), Ok(-q));
    assert_eq!(btc_hedge(q, LIMIT, LIMIT, 12), Ok(-1_000_000_000_000));
    assert_eq!(btc_hedge(q, LIMIT, 1, 0), Err(PerpError::Overflow));
    for args in [
        (0, 1, 1, 8),
        (i64::MIN, 1, 1, 8),
        (1, 0, 1, 8),
        (1, 1, 0, 8),
        (1, 1, 1, 13),
        (1, LIMIT + 1, 1, 8),
    ] {
        assert!(btc_hedge(args.0, args.1, args.2, args.3).is_err());
    }
    assert_eq!(
        minimum_fee(&[fill(1, q, LIMIT)], 1),
        Err(PerpError::Overflow)
    );
    for invalid in [
        Fill {
            decimals: 12,
            ..fill(0, 1, 1)
        },
        fill(1, 0, 1),
        fill(1, 1, 0),
        Fill {
            funding: i128::MIN,
            ..fill(1, 1, 1)
        },
    ] {
        assert!(minimum_fee(&[invalid], 100).is_err());
    }
    assert!(minimum_fee(&[], 1).is_err());
    assert!(minimum_fee(&[fill(1, 1, 1)], 0).is_err());
}

#[test]
fn role_exclusivity_and_fee_floors() {
    let a = fill(1, 100000000, 3000 * USD);
    let b = fill(0, -100000000, 60000 * USD);
    let c = fill(2, -1000000, 150 * USD);
    let maker = |f| Fill {
        role: Role::Maker,
        ..f
    };
    assert_eq!(minimum_fee(&[a, b], 100), Ok(12_000_000));
    assert_eq!(minimum_fee(&[maker(a), b], 100), Ok(12_000_000));
    assert_eq!(minimum_fee(&[maker(b), a], 100), Ok(600_000));
    assert_eq!(minimum_fee(&[maker(a), maker(b)], 100), Ok(0));
    assert_eq!(minimum_fee(&[a, Fill { delta: 1, ..b }], 100), Ok(600_000));
    assert_eq!(
        minimum_fee(&[a, Fill { delta: -1, ..b }], 1),
        Ok(60_000_000)
    );
    assert_eq!(
        minimum_fee(
            &[
                a,
                Fill {
                    delta: -b.delta,
                    ..b
                }
            ],
            100
        ),
        Ok(12_600_000)
    );
    assert_eq!(minimum_fee(&[a, c], 100), Ok(630_000));
    assert_eq!(minimum_fee(&[a, b, c], 100), Ok(12_630_000));
    assert_eq!(minimum_fee(&[a, b, maker(c)], 100), Ok(12_600_000));
    assert!(minimum_fee(&[a, b, a], 100).is_err());
    assert_eq!(minimum_fee(&[fill(1, 1, 499999 * USD + 1)], 100), Ok(1));
    // Matched part and residual each floor to zero in isolation.
    let pair = [fill(1, 100000000, 5000), fill(0, -100000000, 4999)];
    assert_eq!(minimum_fee(&pair, 1), Ok(1));
}

#[test]
fn implied_depth_and_directional_rounding() {
    let level = |price, quantity| Level { price, quantity };
    let base = Book {
        bids: vec![level(2, 1)],
        asks: vec![level(3, 1), level(4, 1)],
    };
    let btc = Book {
        bids: vec![level(3, 50), level(2, 150), level(1, 1000)],
        asks: vec![level(7, 100)],
    };
    let book = implied_book(&base, &btc, 6).unwrap();
    assert_eq!(
        book.bids,
        vec![Quote {
            ratio: (2, 7),
            sats: 28_571_428,
            depth_usd: (200, SATS)
        }]
    );
    let asks: Vec<_> = book.asks.iter().map(|q| (q.ratio, q.depth_usd.0)).collect();
    assert_eq!(
        asks,
        vec![((3, 3), 150), ((3, 2), 150), ((4, 2), 150), ((4, 1), 250)]
    );
    let base = Book {
        bids: vec![],
        asks: vec![level(1, 1)],
    };
    assert_eq!(
        implied_book(&base, &btc, 8).unwrap().asks[0].sats,
        33_333_334
    );
}

#[test]
fn malformed_books_and_depth_overflow() {
    let level = |price| Level { price, quantity: 1 };
    let empty = Book {
        bids: vec![],
        asks: vec![],
    };
    for bad in [
        Book {
            bids: vec![level(2)],
            asks: vec![level(1)],
        },
        Book {
            bids: vec![level(1), level(2)],
            asks: vec![],
        },
        Book {
            bids: vec![],
            asks: vec![level(2), level(1)],
        },
        Book {
            bids: vec![level(0)],
            asks: vec![],
        },
        Book {
            bids: vec![],
            asks: vec![Level {
                price: 10,
                quantity: 0,
            }],
        },
    ] {
        assert!(implied_book(&empty, &bad, 8).is_err());
    }
    let huge = Book {
        bids: vec![Level {
            price: LIMIT,
            quantity: LIMIT,
        }],
        asks: vec![level(LIMIT)],
    };
    assert_eq!(implied_book(&huge, &huge, 0), Err(PerpError::Overflow));
}

#[test]
fn atomic_entry_netting_and_close() {
    let start = portfolio();
    let pair = fill(1, 100000001, 3000 * USD)
        .cross_entry(60000 * USD, Role::Taker, 0)
        .unwrap();
    let open = start.apply(step(&pair), 100).unwrap();
    assert_eq!(open.state_seq, 1);
    assert_eq!(
        (open.positions[0].quantity, open.positions[1].quantity),
        (-5_000_000, 100000001)
    );
    assert_eq!(open.fees, 600000);
    let more = fill(2, 1000000, 150 * USD)
        .cross_entry(60000 * USD, Role::Taker, 0)
        .unwrap();
    let net = open.apply(step(&more), 100).unwrap();
    assert_eq!(net.positions.len(), 3);
    assert_eq!(net.positions[0].quantity, -5250000);
    let close = [
        fill(0, 5000000, 61000 * USD),
        fill(1, -100000001, 3100 * USD),
    ];
    let s = step(&close);
    s.verify_cross(Some(&pair)).unwrap();
    let closed = open.apply(s, 100).unwrap();
    assert_eq!(closed.state_seq, 2);
    assert_eq!(closed.realized_pnl_usd, 5000000100);
    assert_eq!(closed.fees, 1220000);
    assert_eq!(closed.trader + closed.fees, start.trader);
    assert!(closed.positions.is_empty());
    open.verify_cross_transition(&closed, s, 100, Some(&pair))
        .unwrap();
}

#[test]
fn reject_tampered_legs_and_fee_evasion() {
    let start = portfolio();
    let pair = fill(1, 100000000, 3000 * USD)
        .cross_entry(60000 * USD, Role::Taker, 0)
        .unwrap();
    let mut bad = pair;
    bad[1].delta = -1;
    assert!(step(&bad).verify_cross(None).is_err());
    assert!(step(&pair[..1]).verify_cross(None).is_err());
    let mut s = step(&pair);
    let mut next = start.apply(s, 100).unwrap();
    next.positions[0].quantity += 1;
    assert!(start.verify_transition(&next, s, 100).is_err());
    next.positions.remove(0);
    assert!(start.verify_transition(&next, s, 100).is_err());
    s.fee -= 1;
    assert_eq!(start.apply(s, 100), Err(PerpError::Fee));
    s.fee = start.trader + 1;
    assert_eq!(start.apply(s, 100), Err(PerpError::Fee));
    let close = [fill(0, 1, 61000 * USD), fill(1, -100000000, 3100 * USD)];
    assert!(step(&close).verify_cross(Some(&pair)).is_err());
    assert_eq!(start, portfolio());
}

#[test]
fn partial_close_rebase_and_reversal() {
    let a = portfolio()
        .apply(step(&[fill(1, 100000000, 3000 * USD)]), 100)
        .unwrap();
    let reduce = Fill {
        funding: i128::from(USD) << 32,
        role: Role::Maker,
        ..fill(1, -50000000, 3100 * USD)
    };
    let b = a.apply(step(&[reduce]), 100).unwrap();
    assert_eq!(b.realized_pnl_usd, 4950000000);
    assert_eq!(b.positions[0].entry_price, 3000 * USD);
    let c = b
        .apply(
            step(&[Fill {
                delta: 50000000,
                ..reduce
            }]),
            100,
        )
        .unwrap();
    assert_eq!(c.realized_pnl_usd, 9900000000);
    assert_eq!(c.positions[0].entry_funding, reduce.funding);
    let d = c
        .apply(
            step(&[Fill {
                delta: -200000000,
                price: 3000 * USD,
                ..reduce
            }]),
            100,
        )
        .unwrap();
    assert_eq!(d.realized_pnl_usd, -i128::from(USD));
    assert_eq!(d.positions[0].quantity, -100000000);
}

#[test]
fn pnl_floor_and_index_extremes() {
    let mut p = Position {
        market_id: 1,
        quantity: -1,
        entry_price: 1,
        entry_funding: 0,
    };
    assert_eq!(p.pnl(2, 0, 8), Ok(-1));
    assert_eq!(p.pnl(2, 1 << 32, 8), Ok(0));
    p.quantity = LIMIT as i64;
    p.entry_funding = INDEX;
    assert_eq!(p.pnl(1, -INDEX, 0).unwrap(), 2 * 10i128.pow(36));
    assert_eq!(p.pnl(1, -INDEX, 12).unwrap(), 2 * 10i128.pow(24));
    assert!(p.pnl(1, INDEX + 1, 8).is_err());
}

#[test]
fn state_bytes_and_epoch_domain() {
    let mut p = portfolio();
    p.fees = 1441;
    p.realized_pnl_usd = -17;
    p.aux.push(Auxiliary {
        balance: 23,
        price: 100000001,
    });
    p.positions.push(Position {
        market_id: 0,
        quantity: -3333333,
        entry_price: 123456789,
        entry_funding: -123456789,
    });
    assert_eq!(p.encode().unwrap().len(), 374);
    let digest = p.digest([9; 32], [10; 32], 11).unwrap();
    assert_eq!(
        digest.to_lower_hex_string(),
        "b80a197b34a6db3219659b25c483ac0c4c2240938720e644da15c0f5b375017f"
    );
    assert_ne!(digest, p.digest([9; 32], [10; 32], 12).unwrap());
    assert!(p.validate(3000001441, 1442).is_err());
    assert!(p.validate(3000001440, 0).is_err());
}

#[test]
fn portfolio_bounds_and_clock() {
    let mut p = portfolio();
    let fills = [fill(1, 1, 1)];
    let mut s = step(&fills);
    s.height = 122;
    assert!(p.apply(s, 100).is_err());
    p.state_seq = u64::MAX;
    assert_eq!(p.apply(step(&fills), 100), Err(PerpError::Overflow));
    p.state_seq = 0;
    p.trader = u64::MAX;
    assert_eq!(p.encode(), Err(PerpError::Overflow));
    let mut p = portfolio();
    p.positions = (0..16)
        .map(|market_id| Position {
            market_id,
            quantity: LIMIT as i64,
            entry_price: 1,
            entry_funding: 0,
        })
        .collect();
    assert!(p.encode().is_ok());
    assert!(p.apply(step(&fills), 100).is_err());
    assert!(p.apply(step(&[fill(16, 1, 1)]), 100).is_err());
    p.positions.swap(1, 2);
    assert!(p.encode().is_err());
    p.positions.clear();
    p.realized_pnl_usd = i128::MIN;
    assert!(p.encode().is_err());
}

#[test]
fn bilateral_signatures_bind_epoch_and_balances() {
    use crate::bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    let mut state = portfolio();
    let secp = Secp256k1::new();
    let msg = Message::from_digest(state.digest([1; 32], [2; 32], 3).unwrap());
    let sign = |n| {
        let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[n; 32]).unwrap());
        (
            key.x_only_public_key().0,
            secp.sign_schnorr_no_aux_rand(&msg, &key),
        )
    };
    let trader = sign(1);
    let clearing = sign(2);
    state
        .verify_signatures([1; 32], [2; 32], 3, trader, clearing)
        .unwrap();
    assert!(state
        .verify_signatures([1; 32], [2; 32], 4, trader, clearing)
        .is_err());
    assert!(state
        .verify_signatures([1; 32], [2; 32], 3, trader, (clearing.0, trader.1))
        .is_err());
    state.trader -= 1;
    state.reserve += 1;
    assert!(state
        .verify_signatures([1; 32], [2; 32], 3, trader, clearing)
        .is_err());
}
