//! Atomic USD fills and synthetic BTC quotes. Prices are USD atoms (10^-8 USD)
//! per whole base unit. Quantities are signed base atoms, with BTC in satoshis.

use super::{price, settlement_scale, PerpError, PledgeStatic, LIMIT, SATS};
use crate::bitcoin::hashes::{sha256, Hash, HashEngine};
use crate::bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};

const FUNDING_UNIT: i128 = 1 << 32;
const MAX_INDEX: u128 = 100_000_000_000_000_000_000 << 32;
const MAX_MONEY: u64 = 40_000_000_000_000_000;

/// Round to the nearest integer, breaking ties away from zero.
pub fn round_half_away(n: i128, d: i128) -> Result<i128, PerpError> {
    if d <= 0 {
        return Err(PerpError::Invalid("denominator"));
    }
    let r = (n % d).abs();
    Ok(n / d + if r >= d - r { n.signum() } else { 0 })
}

fn quantity(q: i64) -> Result<(), PerpError> {
    if q == 0 || q.unsigned_abs() > LIMIT {
        return Err(PerpError::Invalid("quantity"));
    }
    Ok(())
}

fn scale(decimals: u8) -> Result<u128, PerpError> {
    if decimals > 12 {
        return Err(PerpError::Invalid("base decimals"));
    }
    Ok(10u128.pow(decimals.into()))
}

// Cancel the common power of ten first. A remaining numerator overflow
// implies a hedge larger than the maximum position even at the highest BTC price.
fn hedge_fraction(q: i64, base: u64, btc: u64, decimals: u8) -> Result<(i128, i128), PerpError> {
    quantity(q)?;
    price(base)?;
    price(btc)?;
    let unit = scale(decimals)?;
    let common = unit.min(SATS);
    let n = (-i128::from(q) * i128::from(base))
        .checked_mul((SATS / common) as i128)
        .ok_or(PerpError::Overflow)?;
    Ok((n, i128::from(btc) * (unit / common) as i128))
}

/// Signed BTC entry hedge. A zero result cannot form an atomic cross pair.
pub fn btc_hedge(q: i64, base: u64, btc: u64, decimals: u8) -> Result<i64, PerpError> {
    let (n, d) = hedge_fraction(q, base, btc, decimals)?;
    let hedge = round_half_away(n, d)?;
    if hedge.unsigned_abs() > u128::from(LIMIT) {
        return Err(PerpError::Invalid("hedge quantity"));
    }
    Ok(hedge as i64)
}

/// Check the BTC PnL identity for every subsequent pair of marks.
///
/// Subtracting the continuous ratio PnL from the two-leg mark PnL cancels
/// the base mark exactly. The remainder is (hedge - n/d) times the BTC
/// price change divided by 10^8. Bound its coefficient in satoshis before
/// multiplication, including when the BTC price change is zero.
pub fn verify_btc_pnl(
    q: i64,
    hedge: i64,
    base: u64,
    btc: u64,
    decimals: u8,
) -> Result<(), PerpError> {
    let (n, d) = hedge_fraction(q, base, btc, decimals)?;
    if hedge.unsigned_abs() > LIMIT
        || i128::from(hedge) != round_half_away(n, d)?
        || (i128::from(hedge) * d - n).abs() > d / 2
    {
        return Err(PerpError::Invalid("BTC hedge"));
    }
    Ok(())
}

/// Execution role on one USD book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Resting liquidity.
    Maker,
    /// Aggressing liquidity.
    Taker,
}

/// One authorized net execution per modified market.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fill {
    /// Market slot, zero for BTC.
    pub market_id: u8,
    /// Decimal exponent from the authenticated market catalog.
    pub decimals: u8,
    /// Signed base atom change.
    pub delta: i64,
    /// Execution price.
    pub price: u64,
    /// Role on this leg.
    pub role: Role,
    /// Attested funding index scaled by 2^32.
    pub funding: i128,
}

impl Fill {
    fn validate(&self) -> Result<(), PerpError> {
        let expected = match self.market_id {
            0 | 1 | 3 | 6 => 8,
            7 => 4,
            2 | 4 | 5 | 8..=24 => 6,
            _ => self.decimals,
        };
        if self.decimals != expected || self.funding.unsigned_abs() > MAX_INDEX {
            return Err(PerpError::Invalid("market scale or funding"));
        }
        scale(self.decimals)?;
        price(self.price)?;
        quantity(self.delta)
    }

    /// Rounded-up taker notional in reference USD atoms.
    pub fn taker_notional(&self) -> Result<u128, PerpError> {
        self.validate()?;
        Ok(match self.role {
            Role::Maker => 0,
            Role::Taker => (u128::from(self.delta.unsigned_abs()) * u128::from(self.price))
                .div_ceil(scale(self.decimals)?),
        })
    }

    /// Pair this base fill with the exact BTC hedge at the specified BTC execution.
    pub fn cross_entry(
        self,
        btc_price: u64,
        btc_role: Role,
        btc_funding: i128,
    ) -> Result<[Fill; 2], PerpError> {
        self.validate()?;
        if self.market_id == 0 {
            return Err(PerpError::Invalid("base market"));
        }
        let btc = Fill {
            market_id: 0,
            decimals: 8,
            delta: btc_hedge(self.delta, self.price, btc_price, self.decimals)?,
            price: btc_price,
            role: btc_role,
            funding: btc_funding,
        };
        btc.validate()?;
        Ok([self, btc])
    }
}

/// Minimum two-basis-point fee in settlement atoms. A drifted close uses
/// the original quantities and current prices. Combine matched notional
/// and residual before either floor. Reject splits within a market.
pub fn minimum_fee(fills: &[Fill], settle_scale: u64) -> Result<u64, PerpError> {
    let divisor = settlement_scale(settle_scale)?;
    if fills.is_empty() || fills.len() > 256 {
        return Err(PerpError::Invalid("fill count"));
    }
    let mut seen = [false; 256];
    let mut sum = 0;
    let mut largest = 0;
    let charge = |n: u128| n / divisor * 2 / 10_000;
    for fill in fills {
        if std::mem::replace(&mut seen[usize::from(fill.market_id)], true) {
            return Err(PerpError::Invalid("duplicate market"));
        }
        let n = fill.taker_notional()?;
        largest = largest.max(n);
        sum += charge(n);
    }
    let paired = matches!(fills, [a,b] if seen[0] && a.delta.signum() != b.delta.signum());
    let fee = if paired { charge(largest) } else { sum };
    fee.try_into().map_err(|_| PerpError::Overflow)
}

/// Best-first bids and asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book<T> {
    /// Descending bids.
    pub bids: Vec<T>,
    /// Ascending asks.
    pub asks: Vec<T>,
}

/// One USD level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level {
    /// USD atoms per whole unit.
    pub price: u64,
    /// Positive base atoms available.
    pub quantity: u64,
}

/// Exact implied ratio and matched depth, with a conservative satoshi quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    /// BTC per whole base unit as a numerator and denominator.
    pub ratio: (u64, u64),
    /// Satoshis per whole unit, rounded down for bids and up for asks.
    pub sats: u128,
    /// USD atoms as a numerator and denominator.
    pub depth_usd: (u128, u128),
}

impl Book<Level> {
    fn validate(&self) -> Result<(), PerpError> {
        for level in self.bids.iter().chain(&self.asks) {
            price(level.price)?;
            if !(1..=LIMIT).contains(&level.quantity) {
                return Err(PerpError::Invalid("level quantity"));
            }
        }
        if self.bids.windows(2).any(|w| w[0].price < w[1].price)
            || self.asks.windows(2).any(|w| w[0].price > w[1].price)
            || matches!((self.bids.first(), self.asks.first()), (Some(b), Some(a)) if b.price > a.price)
        {
            return Err(PerpError::Invalid("book ordering"));
        }
        Ok(())
    }
}

/// Match opposite sides by cumulative USD depth, preserving fractional atoms.
pub fn implied_book(
    base: &Book<Level>,
    btc: &Book<Level>,
    decimals: u8,
) -> Result<Book<Quote>, PerpError> {
    base.validate()?;
    btc.validate()?;
    let unit = scale(decimals)?;
    let denominator = unit.max(SATS);
    let depth = |level: Level, scale: u128| {
        (u128::from(level.price) * u128::from(level.quantity))
            .checked_mul(denominator / scale)
            .ok_or(PerpError::Overflow)
    };
    let match_side = |mut a: &[Level], mut b: &[Level], ask: bool| {
        let mut quotes = Vec::new();
        let (mut x, mut y) = (0, 0);
        while let (Some(left), Some(right)) = (a.first(), b.first()) {
            if x == 0 {
                x = depth(*left, unit)?;
            }
            if y == 0 {
                y = depth(*right, SATS)?;
            }
            let matched = x.min(y);
            let numerator = u128::from(left.price) * SATS;
            let divisor = u128::from(right.price);
            let sats = if ask {
                numerator.div_ceil(divisor)
            } else {
                numerator / divisor
            };
            if sats > 0 {
                quotes.push(Quote {
                    ratio: (left.price, right.price),
                    sats,
                    depth_usd: (matched, denominator),
                });
            }
            x -= matched;
            y -= matched;
            if x == 0 {
                a = &a[1..];
            }
            if y == 0 {
                b = &b[1..];
            }
        }
        Ok::<_, PerpError>(quotes)
    };
    Ok(Book {
        bids: match_side(&base.bids, &btc.asks, false)?,
        asks: match_side(&base.asks, &btc.bids, true)?,
    })
}

/// A nonzero net position in the signed portfolio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    /// Market slot.
    pub market_id: u8,
    /// Signed base atoms.
    pub quantity: i64,
    /// USD entry price.
    pub entry_price: u64,
    /// Funding basis scaled by 2^32.
    pub entry_funding: i128,
}

impl Position {
    fn validate(&self) -> Result<(), PerpError> {
        quantity(self.quantity)?;
        price(self.entry_price)?;
        if self.entry_funding.unsigned_abs() > MAX_INDEX {
            return Err(PerpError::Invalid("entry funding"));
        }
        Ok(())
    }

    /// Realized or mark PnL in USD atoms, floored once including funding.
    pub fn pnl(&self, mark: u64, funding: i128, decimals: u8) -> Result<i128, PerpError> {
        self.validate()?;
        price(mark)?;
        if funding.unsigned_abs() > MAX_INDEX {
            return Err(PerpError::Invalid("funding"));
        }
        let change = (i128::from(mark) - i128::from(self.entry_price)) * FUNDING_UNIT
            - (funding - self.entry_funding);
        let d = scale(decimals)? as i128 * FUNDING_UNIT;
        let q = i128::from(self.quantity);
        // Divide before multiplying. The remainder product is below 10^16 * 10^12 * 2^32.
        Ok(q * change.div_euclid(d) + (q * change.rem_euclid(d)).div_euclid(d))
    }
}

/// Auxiliary collateral amount and last co-signed USD mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auxiliary {
    /// Locked collateral atoms.
    pub balance: u64,
    /// Last USD price.
    pub price: u64,
}

/// Signed state within one vault funding epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Portfolio {
    /// Monotone step number.
    pub state_seq: u64,
    /// Unix time in seconds.
    pub state_time_s: u32,
    /// Minimum Sequentia height.
    pub min_seq_height: u32,
    /// Available settlement balance.
    pub trader: u64,
    /// Clearing maker reserve.
    pub reserve: u64,
    /// Accumulated staker fees.
    pub fees: u64,
    /// Bond locked against Bitcoin release.
    pub release_bond: u64,
    /// Realized USD carry in reference atoms.
    pub realized_pnl_usd: i128,
    /// Up to two auxiliary balances in descriptor order.
    pub aux: Vec<Auxiliary>,
    /// Immutable registered BTC pledge, if any.
    pub pledge: Option<PledgeStatic>,
    /// At most sixteen nonzero positions in strictly ascending order.
    pub positions: Vec<Position>,
}

/// Authorized fills and clock values for a single step.
#[derive(Clone, Copy, Debug)]
pub struct Step<'a> {
    /// Execution time.
    pub time: u32,
    /// Minimum Sequentia height.
    pub height: u32,
    /// All executions, one per modified slot.
    pub fills: &'a [Fill],
    /// Latest auxiliary USD prices, in descriptor order.
    pub aux_prices: &'a [u64],
    /// Agreed fee transfer, at least the protocol minimum.
    pub fee: u64,
}

impl Step<'_> {
    /// Verify a two-leg entry or a close of the supplied original paired fills.
    /// Use the original allocation for closes since the BTC slot can hold many hedges.
    pub fn verify_cross(&self, opening: Option<&[Fill; 2]>) -> Result<(), PerpError> {
        fn legs(fills: &[Fill]) -> Result<(Fill, Fill), PerpError> {
            let (base, btc) = match fills {
                [a, b] if a.market_id != 0 && b.market_id == 0 => (*a, *b),
                [a, b] if b.market_id != 0 && a.market_id == 0 => (*b, *a),
                _ => return Err(PerpError::Invalid("cross legs")),
            };
            base.validate()?;
            btc.validate()?;
            Ok((base, btc))
        }
        let (base, btc) = legs(self.fills)?;
        let (entry, hedge) = if let Some(original) = opening {
            let (a, b) = legs(original)?;
            if a.market_id != base.market_id
                || a.decimals != base.decimals
                || a.delta != -base.delta
                || b.delta != -btc.delta
            {
                return Err(PerpError::Invalid("cross close"));
            }
            (a, b)
        } else {
            (base, btc)
        };
        verify_btc_pnl(
            entry.delta,
            hedge.delta,
            entry.price,
            hedge.price,
            entry.decimals,
        )
    }
}

impl Portfolio {
    /// Validate tuple bounds, the settlement partition and the epoch fee floor.
    pub fn validate(&self, total: u64, fee_floor: u64) -> Result<(), PerpError> {
        if self.state_time_s < 500_000_000
            || self.min_seq_height >= 500_000_000
            || self.realized_pnl_usd.unsigned_abs() > 1_000_000_000_000_000_000
            || self.positions.len() > 16
            || self.aux.len() > 2
            || total == 0
            || self.fees < fee_floor
            || self.total()? != total
            || self
                .positions
                .windows(2)
                .any(|w| w[0].market_id >= w[1].market_id)
        {
            return Err(PerpError::Invalid("portfolio"));
        }
        let mut locked = total;
        for aux in &self.aux {
            price(aux.price)?;
            locked = locked.checked_add(aux.balance).ok_or(PerpError::Overflow)?;
        }
        if locked > MAX_MONEY {
            return Err(PerpError::Invalid("locked amount"));
        }
        match &self.pledge {
            Some(p) if self.release_bond >= p.b_rel_min_atoms => p.validate()?,
            None if self.release_bond == 0 => (),
            _ => return Err(PerpError::Invalid("release bond")),
        }
        for pos in &self.positions {
            pos.validate()?;
        }
        Ok(())
    }

    fn total(&self) -> Result<u64, PerpError> {
        [self.trader, self.reserve, self.fees, self.release_bond]
            .into_iter()
            .try_fold(0u64, |a, b| a.checked_add(b).ok_or(PerpError::Overflow))
    }

    /// Canonical section 4.2 state bytes. Counts and script lengths occupy one byte.
    pub fn encode(&self) -> Result<Vec<u8>, PerpError> {
        self.validate(self.total()?, 0)?;
        let mut data = Vec::new();
        data.extend(self.state_seq.to_le_bytes());
        data.extend(self.state_time_s.to_le_bytes());
        data.extend(self.min_seq_height.to_le_bytes());
        for bucket in [self.trader, self.reserve, self.fees, self.release_bond] {
            data.extend(bucket.to_le_bytes());
        }
        data.extend(self.realized_pnl_usd.to_le_bytes());
        data.push(self.aux.len() as u8);
        for aux in &self.aux {
            data.extend(aux.price.to_le_bytes());
        }
        for aux in &self.aux {
            data.extend(aux.balance.to_le_bytes());
        }
        match &self.pledge {
            Some(p) => data.extend(p.state_tuple()?),
            None => data.extend([0; 258]),
        }
        data.push(self.positions.len() as u8);
        for p in &self.positions {
            data.extend(u16::from(p.market_id).to_le_bytes());
            data.extend(p.quantity.to_le_bytes());
            data.extend(p.entry_price.to_le_bytes());
            data.extend(p.entry_funding.to_le_bytes());
        }
        Ok(data)
    }

    /// Tagged state digest for bilateral authorization within one epoch.
    pub fn digest(
        &self,
        genesis: [u8; 32],
        vault_id: [u8; 32],
        epoch: u64,
    ) -> Result<[u8; 32], PerpError> {
        if self
            .pledge
            .as_ref()
            .is_some_and(|p| p.vault.vault_id != vault_id)
        {
            return Err(PerpError::Invalid("vault ID"));
        }
        let tag = sha256::Hash::hash(b"SeqDEX/perp-state");
        let mut engine = sha256::Hash::engine();
        engine.input(tag.as_byte_array());
        engine.input(tag.as_byte_array());
        engine.input(&genesis);
        engine.input(&vault_id);
        engine.input(&epoch.to_le_bytes());
        engine.input(&self.encode()?);
        Ok(sha256::Hash::from_engine(engine).to_byte_array())
    }

    /// Verify both state signatures using the epoch's trader and clearing keys.
    pub fn verify_signatures(
        &self,
        genesis: [u8; 32],
        vault_id: [u8; 32],
        epoch: u64,
        trader: (XOnlyPublicKey, Signature),
        clearing: (XOnlyPublicKey, Signature),
    ) -> Result<(), PerpError> {
        let message = Message::from_digest(self.digest(genesis, vault_id, epoch)?);
        let secp = Secp256k1::verification_only();
        for (key, signature) in [trader, clearing] {
            secp.verify_schnorr(&signature, &message, &key)
                .map_err(|_| PerpError::Invalid("state signature"))?;
        }
        Ok(())
    }

    fn trade(&mut self, fill: Fill) -> Result<(), PerpError> {
        let mut next = Position {
            market_id: fill.market_id,
            quantity: fill.delta,
            entry_price: fill.price,
            entry_funding: fill.funding,
        };
        match self
            .positions
            .binary_search_by_key(&fill.market_id, |p| p.market_id)
        {
            Err(i) => self.positions.insert(i, next),
            Ok(i) => {
                let mut old = self.positions[i];
                let q = old
                    .quantity
                    .checked_add(fill.delta)
                    .ok_or(PerpError::Overflow)?;
                // Partial closes keep the remaining basis. Increases and reversals
                // realize the old lot and rebase at the current fill.
                if q.signum() == old.quantity.signum()
                    && q.unsigned_abs() < old.quantity.unsigned_abs()
                {
                    next = old;
                    old.quantity = -fill.delta;
                }
                let pnl = old.pnl(fill.price, fill.funding, fill.decimals)?;
                self.realized_pnl_usd = self
                    .realized_pnl_usd
                    .checked_add(pnl)
                    .ok_or(PerpError::Overflow)?;
                if q == 0 {
                    self.positions.remove(i);
                } else {
                    next.quantity = q;
                    self.positions[i] = next;
                }
            }
        }
        Ok(())
    }

    /// Apply one atomic step to a validated epoch state. The caller authenticates
    /// fills and marks and checks oracle admission and margin separately.
    pub fn apply(&self, step: Step<'_>, settle_scale: u64) -> Result<Self, PerpError> {
        let total = self.total()?;
        self.validate(total, 0)?;
        if step.time < self.state_time_s
            || step.height < self.min_seq_height
            || step.aux_prices.len() != self.aux.len()
        {
            return Err(PerpError::Transition);
        }
        if step.fee < minimum_fee(step.fills, settle_scale)? {
            return Err(PerpError::Fee);
        }
        let mut next = self.clone();
        next.state_seq = self.state_seq.checked_add(1).ok_or(PerpError::Overflow)?;
        next.state_time_s = step.time;
        next.min_seq_height = step.height;
        next.trader = self.trader.checked_sub(step.fee).ok_or(PerpError::Fee)?;
        next.fees = self.fees.checked_add(step.fee).ok_or(PerpError::Overflow)?;
        for (aux, mark) in next.aux.iter_mut().zip(step.aux_prices) {
            aux.price = *mark;
        }
        for fill in step.fills {
            next.trade(*fill)?;
        }
        next.validate(total, self.fees)?;
        Ok(next)
    }

    /// Recompute all slots and balances from authorized executions. For synthetic
    /// orders, also check [`Step::verify_cross`] against the original allocation.
    pub fn verify_transition(
        &self,
        proposed: &Self,
        step: Step<'_>,
        settle_scale: u64,
    ) -> Result<(), PerpError> {
        if self.apply(step, settle_scale)? != *proposed {
            return Err(PerpError::Transition);
        }
        Ok(())
    }

    /// Check both legs and the complete proposed state for a synthetic entry
    /// or the reversal of a previously authenticated pair after price drift.
    pub fn verify_cross_transition(
        &self,
        proposed: &Self,
        step: Step<'_>,
        settle_scale: u64,
        opening: Option<&[Fill; 2]>,
    ) -> Result<(), PerpError> {
        step.verify_cross(opening)?;
        self.verify_transition(proposed, step, settle_scale)
    }
}
