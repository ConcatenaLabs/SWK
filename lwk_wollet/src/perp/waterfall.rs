//! Exact portfolio valuation and terminal distributions (sections 4.3 and 5.3.2).
//! All USD amounts are in reference atoms. Settlement and auxiliary outputs
//! are in whole atoms of their respective assets.

use crate::bitcoin::TxOut;

use super::{
    settlement_scale, sha_outputs, MarketLeaf, PerpError, Portfolio, Position, Receipt, Step, SATS,
};

const BPS: u128 = 10_000;
const FUNDING_UNIT: i128 = 1 << 32;

// Little-endian base 2^32. Only a wide product and division by a positive
// divisor of at most 10^12 * 2^32 are needed. Both limb operations fit u128.
struct U256([u32; 8]);

impl U256 {
    fn product(mut a: u128, b: u64) -> Self {
        let mut limbs = [0; 8];
        let mut carry = 0;
        for limb in &mut limbs {
            let partial = u128::from(a as u32) * u128::from(b) + carry;
            *limb = partial as u32;
            carry = partial >> 32;
            a >>= 32;
        }
        Self(limbs)
    }

    fn div_rem(self, divisor: u128) -> Result<(u128, u128), PerpError> {
        let (mut quotient, mut remainder) = (0u128, 0u128);
        for limb in self.0.into_iter().rev() {
            let partial = (remainder << 32) | u128::from(limb);
            quotient =
                quotient.checked_mul(1 << 32).ok_or(PerpError::Overflow)? | (partial / divisor);
            remainder = partial % divisor;
        }
        Ok((quotient, remainder))
    }
}

// One floor after combining the mark and funding changes. The numerator
// needs up to 154 bits, but division removes at least 32 bits. Even sixteen
// positions plus realized carry and collateral fit in a signed 128-bit sum.
fn position_pnl(pos: &Position, price: u64, funding: i128, unit: u128) -> Result<i128, PerpError> {
    let change = (i128::from(price) - i128::from(pos.entry_price)) * FUNDING_UNIT
        - (funding - pos.entry_funding);
    let numerator = U256::product(change.unsigned_abs(), pos.quantity.unsigned_abs());
    let (q, r) = numerator.div_rem(unit * FUNDING_UNIT as u128)?;
    let q = i128::try_from(q).map_err(|_| PerpError::Overflow)?;
    Ok(if (pos.quantity < 0) != (change < 0) {
        -q - i128::from(r != 0)
    } else {
        q
    })
}

/// Price series used for all positions and collateral in one valuation.
#[derive(Clone, Copy, Debug)]
pub enum PriceKind {
    /// Quorum median mark.
    Mark,
    /// Quorum median 60-second TWAP.
    Twap60,
}

/// Verified observation and corresponding catalog rates.
#[derive(Clone, Copy, Debug)]
pub struct MarketRisk {
    /// Result of [`super::VerifiedRoots::verify_market`].
    pub median: MarketLeaf,
    /// Initial margin rate in basis points.
    pub imr_bps: u16,
    /// Maintenance margin rate in basis points.
    pub mmr_bps: u16,
    /// Liquidation penalty rate in basis points.
    pub liq_pen_bps: u16,
}

impl MarketRisk {
    fn price(&self, kind: PriceKind) -> u64 {
        match kind {
            PriceKind::Mark => self.median.mark,
            PriceKind::Twap60 => self.median.twap60,
        }
    }
}

/// Auxiliary collateral parameters in vault descriptor order.
#[derive(Clone, Copy, Debug)]
pub struct AuxRisk {
    /// Market used to value this collateral.
    pub market_id: u8,
    /// Asset decimals, checked against the market.
    pub decimals: u8,
    /// Initial collateral weight in basis points.
    pub init_weight_bps: u16,
    /// Maintenance collateral weight in basis points.
    pub maint_weight_bps: u16,
}

/// Epoch parameters and one common quorum snapshot. The caller authenticates
/// the descriptor and receipt, including the credit bit locked at initiation.
#[derive(Clone, Copy, Debug)]
pub struct RiskContext<'a> {
    /// USD reference atoms per settlement atom, 1 or 100.
    pub settle_scale: u64,
    /// Settlement atoms locked in the four buckets.
    pub settle_total: u64,
    /// Committed minimum accumulated fees.
    pub fee_floor: u64,
    /// Anti-fraud bond in settlement atoms.
    pub liq_bond_atoms: u64,
    /// Ordered auxiliary asset parameters.
    pub aux: &'a [AuxRisk],
    /// Medians and rates for the portfolio, sorted by market slot.
    pub markets: &'a [MarketRisk],
    /// True for an active, unexpired BTC credit at the valuation snapshot.
    pub btc_credit_active: bool,
}

/// Section 4.3 valuation for a single price series, in USD reference atoms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Valuation {
    /// Realized carry plus all individually floored position PnLs.
    pub pnl: i128,
    /// Unweighted collateral, excluding ineligible BTC.
    pub raw_collateral: u128,
    /// Unweighted collateral plus PnL.
    pub raw_equity: i128,
    /// Initial weighted collateral plus PnL.
    pub initial_equity: i128,
    /// Maintenance weighted collateral plus PnL.
    pub maintenance_equity: i128,
    /// Sum of rounded initial requirements.
    pub im: u128,
    /// Sum of rounded maintenance requirements.
    pub mm: u128,
    /// Sum of rounded penalties, chargeable only on a dual breach.
    pub penalty: u128,
}

impl Valuation {
    fn breach(&self) -> bool {
        self.maintenance_equity < self.mm as i128
    }

    fn credit(&mut self, balance: u64, price: u64, unit: u128, init: u16, maint: u16) {
        // Portfolio validation bounds every balance by 4 * 10^16 atoms.
        let value = u128::from(balance) * u128::from(price);
        let weighted = |bps: u16| (value * u128::from(bps) / (unit * BPS)) as i128;
        self.raw_collateral += value / unit;
        self.initial_equity += weighted(init);
        self.maintenance_equity += weighted(maint);
    }
}

impl RiskContext<'_> {
    fn market(&self, id: u8) -> Result<&MarketRisk, PerpError> {
        let idx = self
            .markets
            .binary_search_by_key(&id, |m| m.median.market.market_id)
            .map_err(|_| PerpError::Invalid("missing market"))?;
        Ok(&self.markets[idx])
    }

    fn validate_vault(&self, state: &Portfolio) -> Result<(), PerpError> {
        state.validate(self.settle_total, self.fee_floor)?;
        settlement_scale(self.settle_scale)?;
        if self.aux.len() != state.aux.len()
            || self.aux.iter().any(|a| {
                a.decimals > 12 || a.init_weight_bps > 10_000 || a.maint_weight_bps > 10_000
            })
            || (self.btc_credit_active && state.pledge.is_none())
        {
            return Err(PerpError::Invalid("collateral descriptor"));
        }
        Ok(())
    }

    fn validate(&self, state: &Portfolio) -> Result<(), PerpError> {
        self.validate_vault(state)?;
        let mut last = None;
        for m in self.markets {
            m.median.validate()?;
            let id = m.median.market.market_id;
            if last.is_some_and(|prev| prev >= id)
                || m.liq_pen_bps == 0
                || m.liq_pen_bps >= m.mmr_bps
                || m.mmr_bps >= m.imr_bps
                || m.imr_bps > 5000
                || (id == 0 && m.median.market.decimals != 8)
            {
                return Err(PerpError::Invalid("market parameters"));
            }
            last = Some(id);
        }
        for a in self.aux {
            if self.market(a.market_id)?.median.market.decimals != a.decimals {
                return Err(PerpError::Invalid("collateral decimals"));
            }
        }
        Ok(())
    }

    /// Compute all margin modes, using the same price series throughout.
    pub fn evaluate(&self, state: &Portfolio, kind: PriceKind) -> Result<Valuation, PerpError> {
        self.validate(state)?;
        self.value(state, kind)
    }

    fn value(&self, state: &Portfolio, kind: PriceKind) -> Result<Valuation, PerpError> {
        let mut v = Valuation {
            pnl: state.realized_pnl_usd,
            ..Valuation::default()
        };
        for pos in &state.positions {
            let m = self.market(pos.market_id)?;
            let unit = 10u128.pow(m.median.market.decimals.into());
            let price = m.price(kind);
            v.pnl += position_pnl(pos, price, m.median.funding, unit)?;
            let n = (u128::from(pos.quantity.unsigned_abs()) * u128::from(price)).div_ceil(unit);
            let charge = |bps: u16| (n * u128::from(bps)).div_ceil(BPS);
            let multiplier = if m.median.session_open() { 1 } else { 2 };
            v.im += charge(multiplier * m.imr_bps);
            v.mm += charge(m.mmr_bps);
            v.penalty += charge(m.liq_pen_bps);
        }
        v.initial_equity = v.pnl;
        v.maintenance_equity = v.pnl;
        v.credit(state.trader, self.settle_scale, 1, 10_000, 10_000);
        for (c, a) in state.aux.iter().zip(self.aux) {
            v.credit(
                c.balance,
                self.market(a.market_id)?.price(kind),
                10u128.pow(a.decimals.into()),
                a.init_weight_bps,
                a.maint_weight_bps,
            );
        }
        if let Some(p) = state.pledge.as_ref().filter(|_| self.btc_credit_active) {
            v.credit(p.v_btc_sat, self.market(0)?.price(kind), SATS, 9000, 9500);
        }
        v.raw_equity = v.raw_collateral as i128 + v.pnl;
        Ok(v)
    }

    /// Apply an authorized step and check the section 4.3 off-chain gates on
    /// the resulting state. Every changed market must have a current median.
    pub fn admit(&self, state: &Portfolio, step: Step<'_>) -> Result<Portfolio, PerpError> {
        self.validate(state)?;
        let next = state.apply(step, self.settle_scale)?;
        let mut increasing = false;
        for fill in step.fills {
            let leaf = self.market(fill.market_id)?.median;
            if fill.decimals != leaf.market.decimals || fill.funding != leaf.funding {
                return Err(PerpError::Invalid("fill basis"));
            }
            let quantity = |s: &Portfolio| {
                s.positions
                    .iter()
                    .find(|p| p.market_id == fill.market_id)
                    .map_or(0, |p| p.quantity)
            };
            let (old, new) = (quantity(state), quantity(&next));
            let reducing = new == 0
                || (new.signum() == old.signum() && new.unsigned_abs() < old.unsigned_abs());
            if !reducing {
                if leaf.feed_halted() {
                    return Err(PerpError::Invalid("halted exposure"));
                }
                increasing = true;
            }
        }
        for (c, a) in next.aux.iter().zip(self.aux) {
            if c.price != self.market(a.market_id)?.median.mark {
                return Err(PerpError::Invalid("auxiliary mark"));
            }
        }
        let v = self.value(&next, PriceKind::Mark)?;
        let scale = u128::from(self.settle_scale);
        if v.raw_collateral > 10 * u128::from(self.liq_bond_atoms) * scale
            || 5 * v.pnl.max(0) as u128 > 4 * u128::from(next.reserve) * scale
            || (increasing && v.initial_equity < v.im as i128)
        {
            return Err(PerpError::Invalid("admission limits"));
        }
        Ok(next)
    }

    /// Require a strict maintenance breach on both mark and TWAP, including
    /// frozen observations for closed sessions and halted feeds.
    pub fn is_liquidatable(&self, state: &Portfolio) -> Result<bool, PerpError> {
        Ok(self.liquidation_check(state)?.1)
    }

    fn liquidation_check(&self, state: &Portfolio) -> Result<(Valuation, bool), PerpError> {
        let mark = self.evaluate(state, PriceKind::Mark)?;
        let breach = mark.breach() && self.value(state, PriceKind::Twap60)?.breach();
        Ok((mark, breach))
    }
}

/// Terminal path determining the penalty, returned liquidation bond and prices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitPath {
    /// Fresh exit, charging a penalty only on a dual breach.
    Finalize,
    /// Confirmed liquidation using the locked snapshot. The caller verifies
    /// the contest timing and state timestamp before choosing this path.
    Liquidation,
    /// Timeout using only co-signed carry and last auxiliary prices.
    OracleHaltRecover,
}

/// One asset's senior and junior collections, before adding any reserve or fees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sweep {
    /// Whole atoms collected for the senior loss.
    pub senior: u64,
    /// Excess senior collection credited against the penalty in USD atoms.
    pub slack_usd: u128,
    /// Whole atoms collected separately for the penalty.
    pub junior: u64,
    /// Uncollected balance returned to the trader.
    pub trader: u64,
    /// Senior collection and the insurance share of the penalty.
    pub clearing: u64,
    /// Rounded-down one-fifth share of the junior collection.
    pub drip: u64,
}

/// Terminal assignments, with zero-value transaction outputs to be omitted.
#[derive(Debug)]
pub struct Waterfall {
    /// Settlement atoms to the trader.
    pub t_out: u64,
    /// Settlement atoms to clearing, including returned bonds.
    pub l_out: u64,
    /// Accrued fees and the settlement penalty share.
    pub f_drip_out: u64,
    /// Settlement atoms sent to the release escrow.
    pub e_rel_out: u64,
    /// Settlement collection after any capped profit payment.
    pub settle: Sweep,
    /// Auxiliary outputs in descriptor order.
    pub aux: Vec<Sweep>,
    /// Updated pledge receipt, absent for an unpledged vault.
    pub receipt: Option<Receipt>,
    /// Certified Bitcoin outputs in consensus order, empty on release.
    pub btc_outputs: Vec<TxOut>,
}

// Compare against the value of the entire balance before multiplying the
// deficit by the unit. In the uncapped branch debt * unit <= balance * price,
// even when the original debt would require a wider intermediate.
fn collect(balance: u64, unit: u128, price: u64, debt: u128) -> u64 {
    let price = u128::from(price);
    if debt > u128::from(balance) * price / unit {
        balance
    } else {
        (debt * unit).div_ceil(price) as u64
    }
}

struct Deficits {
    senior: u128,
    junior: u128,
}

impl Deficits {
    // At stage one a settlement atom is worth S_settle USD atoms (unit = 1).
    // For auxiliary assets the same rule applies at unit = 10^decimals.
    fn sweep(&mut self, balance: u64, unit: u128, price: u64) -> Sweep {
        let value = |amount: u64| u128::from(amount) * u128::from(price) / unit;
        let senior = collect(balance, unit, price, self.senior);
        let paid = value(senior);
        let slack_usd = paid.saturating_sub(self.senior);
        self.senior = self.senior.saturating_sub(paid);
        self.junior = self.junior.saturating_sub(slack_usd);
        let junior = collect(balance - senior, unit, price, self.junior);
        self.junior = self.junior.saturating_sub(value(junior));
        let drip = junior / 5;
        Sweep {
            senior,
            slack_usd,
            junior,
            trader: balance - senior - junior,
            clearing: senior + junior - drip,
            drip,
        }
    }
}

impl RiskContext<'_> {
    /// Execute the section 5.3.2 waterfall. Seizure expiry comes from the
    /// current receipt and is independent of the snapshot's BTC credit bit.
    pub fn waterfall(
        &self,
        state: &Portfolio,
        path: ExitPath,
        seize_expired: bool,
    ) -> Result<Waterfall, PerpError> {
        let recovery = path == ExitPath::OracleHaltRecover;
        let (pnl, penalty, returned) = if recovery {
            self.validate_vault(state)?;
            (state.realized_pnl_usd, 0, 0)
        } else {
            let (mark, breach) = self.liquidation_check(state)?;
            let returned = match path {
                ExitPath::Liquidation if !breach => {
                    return Err(PerpError::Invalid("solvent liquidation"))
                }
                ExitPath::Liquidation => self.liq_bond_atoms,
                _ => {
                    for pos in &state.positions {
                        let leaf = self.market(pos.market_id)?.median;
                        if !leaf.session_open() && !leaf.feed_halted() {
                            return Err(PerpError::Invalid("closed session exit"));
                        }
                    }
                    0
                }
            };
            (mark.pnl, if breach { mark.penalty } else { 0 }, returned)
        };
        self.distribute(state, pnl, penalty, returned, recovery, seize_expired)
    }

    fn distribute(
        &self,
        state: &Portfolio,
        pnl: i128,
        penalty: u128,
        returned: u64,
        recovery: bool,
        seize_expired: bool,
    ) -> Result<Waterfall, PerpError> {
        let profit = (pnl.max(0) as u128 / u128::from(self.settle_scale))
            .min(u128::from(state.reserve)) as u64;
        let mut debt = Deficits {
            senior: pnl.min(0).unsigned_abs(),
            junior: penalty,
        };
        let settle = debt.sweep(state.trader + profit, 1, self.settle_scale);
        let mut aux = Vec::with_capacity(state.aux.len());
        for (c, a) in state.aux.iter().zip(self.aux) {
            let price = if recovery {
                c.price
            } else {
                self.market(a.market_id)?.median.mark
            };
            aux.push(debt.sweep(c.balance, 10u128.pow(a.decimals.into()), price));
        }

        let mut btc_outputs = Vec::new();
        let mut receipt = None;
        let mut e_rel_out = 0;
        if let Some(p) = &state.pledge {
            let raw = if recovery {
                0
            } else {
                collect(
                    p.v_btc_sat,
                    SATS,
                    self.market(0)?.median.mark,
                    debt.senior + debt.junior,
                )
            };
            btc_outputs = p.liquidation_outputs(raw, seize_expired)?;
            let released = btc_outputs.is_empty();
            if released {
                e_rel_out = state.release_bond;
            }
            receipt = Some(Receipt {
                pledge_static_hash: p.hash()?,
                status: if released { 1 } else { 2 },
                expected_sha_outputs: if released {
                    [0; 32]
                } else {
                    sha_outputs(&btc_outputs)
                },
            });
        }

        // All terms except the returned bond are partitions of the validated total.
        let t_out = settle.trader;
        let l_out = (state.reserve - profit + settle.clearing + (state.release_bond - e_rel_out))
            .checked_add(returned)
            .ok_or(PerpError::Overflow)?;
        let f_drip_out = state.fees + settle.drip;
        let expected = self
            .settle_total
            .checked_add(returned)
            .ok_or(PerpError::Overflow)?;
        if t_out + l_out + f_drip_out + e_rel_out != expected {
            return Err(PerpError::Invalid("settlement conservation"));
        }
        Ok(Waterfall {
            t_out,
            l_out,
            f_drip_out,
            e_rel_out,
            settle,
            aux,
            receipt,
            btc_outputs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin::{
        secp256k1::{Keypair, Secp256k1, SecretKey},
        OutPoint, ScriptBuf,
    };
    use crate::perp::{
        pledge_token_asset, Auxiliary, Fill, L1BtcMarginVault, MarketId, PledgeStatic, Role, LIMIT,
    };

    fn state() -> Portfolio {
        Portfolio {
            state_seq: 0,
            state_time_s: 1_798_000_000,
            min_seq_height: 1,
            trader: 100,
            reserve: 900,
            fees: 0,
            release_bond: 0,
            realized_pnl_usd: 0,
            aux: vec![],
            pledge: None,
            positions: vec![],
        }
    }

    fn market(id: u8, decimals: u8, mark: u64) -> MarketRisk {
        MarketRisk {
            median: MarketLeaf {
                market: MarketId {
                    market_id: id,
                    base: [id; 32],
                    quote: [1; 32],
                    decimals,
                },
                mark,
                twap60: mark,
                funding: 0,
                flags: 1,
            },
            imr_bps: 1000,
            mmr_bps: 500,
            liq_pen_bps: 100,
        }
    }

    fn context(markets: &[MarketRisk]) -> RiskContext<'_> {
        RiskContext {
            settle_scale: 1,
            settle_total: 1000,
            fee_floor: 0,
            liq_bond_atoms: 10_000_000_000,
            aux: &[],
            markets,
            btc_credit_active: false,
        }
    }

    fn aux(id: u8, decimals: u8) -> AuxRisk {
        AuxRisk {
            market_id: id,
            decimals,
            init_weight_bps: 8000,
            maint_weight_bps: 9000,
        }
    }

    fn pledge() -> PledgeStatic {
        let secp = Secp256k1::new();
        let key = |n| {
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[n; 32]).unwrap())
                .x_only_public_key()
                .0
                .serialize()
        };
        let vault = L1BtcMarginVault {
            vault_id: [1; 32],
            reg_outpoint: elements::OutPoint::null(),
            trader: key(8),
            clearing: key(9),
            oracles: std::array::from_fn(|i| key(i as u8 + 1)),
            h_rel: [5; 32],
            h_btc_longstop: 954400,
        };
        PledgeStatic {
            token_asset: pledge_token_asset(vault.reg_outpoint),
            q_vault_btc: vault.q_vault_btc().unwrap(),
            vault,
            v_btc_sat: 50_000,
            btc_outpoint: OutPoint::null(),
            clearing_btc_spk: ScriptBuf::from_bytes(vec![0x51]),
            h_fund: 950000,
            b_rel_min_atoms: 1,
        }
    }

    fn position(id: u8, quantity: i64, entry_price: u64) -> Position {
        Position {
            market_id: id,
            quantity,
            entry_price,
            entry_funding: 0,
        }
    }

    #[test]
    fn extreme_funding_and_negative_floor() {
        let max_index = 100_000_000_000_000_000_000i128 << 32;
        let mut s = state();
        s.realized_pnl_usd = 1_000_000_000_000_000_000;
        let mut markets = Vec::new();
        for id in 25..41 {
            let mut m = market(id, 0, LIMIT);
            m.median.funding = -max_index;
            markets.push(m);
            let mut pos = position(id, LIMIT as i64, 1);
            pos.entry_funding = max_index;
            s.positions.push(pos);
        }
        let ctx = context(&markets);
        let max_pnl = 16 * i128::from(LIMIT) * (i128::from(LIMIT) - 1 + 2 * (max_index >> 32));
        let v = ctx.evaluate(&s, PriceKind::Mark).unwrap();
        assert_eq!(v.pnl, max_pnl + s.realized_pnl_usd);
        assert_eq!(v.im, 16 * u128::from(LIMIT).pow(2) / 10);
        let w = ctx.waterfall(&s, ExitPath::Finalize, false).unwrap();
        assert_eq!((w.t_out, w.l_out), (1000, 0));
        s.positions.iter_mut().for_each(|p| p.quantity *= -1);
        assert_eq!(
            ctx.evaluate(&s, PriceKind::Mark).unwrap().pnl,
            -max_pnl + s.realized_pnl_usd
        );
        assert_eq!(
            collect(u64::MAX, 10u128.pow(12), 1, max_pnl as u128),
            u64::MAX
        );

        for d in [0, 6, 8, 12] {
            for q in [1, -1, LIMIT as i64, -(LIMIT as i64)] {
                let pos = position(25, q, LIMIT);
                for i in [max_index - 1, -max_index + 1, -1, 1] {
                    assert_eq!(
                        position_pnl(&pos, 1, i, 10u128.pow(d.into())),
                        pos.pnl(1, i, d)
                    );
                }
            }
        }
        assert_eq!(position_pnl(&position(25, 1, 1), 1, 1, 1), Ok(-1));
    }

    #[test]
    fn rounded_roll_carry_cancels_price_change() {
        // verify_perp_math.py check_commodity_roll_neutrality_v3.
        let pos = position(22, 1_000_000, 7_270_990_000);
        assert_eq!(
            position_pnl(&pos, 7_272_000_000, 4_337_916_968_960_000, 1_000_000),
            Ok(0)
        );
    }

    #[test]
    fn haircuts_and_dual_breach_in_frozen_market() {
        let mut s = state();
        s.positions.push(position(25, 1, 1100));
        s.aux.push(Auxiliary {
            balance: 5,
            price: 1,
        });
        let mut pos = market(25, 0, 1000);
        pos.median.flags = 2;
        let mut collateral = market(26, 1, 111);
        collateral.median.twap60 = 112;
        let markets = [pos, collateral];
        let weights = [aux(26, 1)];
        let ctx = RiskContext {
            aux: &weights,
            ..context(&markets)
        };
        let mark = ctx.evaluate(&s, PriceKind::Mark).unwrap();
        assert_eq!(
            mark,
            Valuation {
                pnl: -100,
                raw_collateral: 155,
                raw_equity: 55,
                initial_equity: 44,
                maintenance_equity: 49,
                im: 200,
                mm: 50,
                penalty: 10
            }
        );
        assert_eq!(
            ctx.evaluate(&s, PriceKind::Twap60)
                .unwrap()
                .maintenance_equity,
            50
        );
        assert!(!ctx.is_liquidatable(&s).unwrap());
        assert!(ctx.waterfall(&s, ExitPath::Liquidation, false).is_err());
        assert_eq!(
            ctx.waterfall(&s, ExitPath::Finalize, false).unwrap().aux[0].trader,
            5
        );
        s.realized_pnl_usd = -1;
        assert!(ctx.is_liquidatable(&s).unwrap());
        let w = ctx.waterfall(&s, ExitPath::Liquidation, false).unwrap();
        assert_eq!(w.l_out, 1000 + ctx.liq_bond_atoms);
        assert_eq!(
            (w.aux[0].senior, w.aux[0].slack_usd, w.aux[0].junior),
            (1, 10, 0)
        );
        let mismatched = [aux(26, 2)];
        assert!(RiskContext {
            aux: &mismatched,
            ..ctx
        }
        .is_liquidatable(&s)
        .is_err());
    }

    #[test]
    fn rounded_notional_and_both_price_series() {
        let mut s = state();
        s.positions.push(position(25, 1, 10_001));
        let mut m = market(25, 1, 10_001);
        m.median.twap60 = 9_000;
        let markets = [m];
        let ctx = context(&markets);
        let v = ctx.evaluate(&s, PriceKind::Mark).unwrap();
        assert_eq!((v.im, v.mm, v.penalty), (101, 51, 11));
        assert_eq!(ctx.evaluate(&s, PriceKind::Twap60).unwrap().pnl, -101);
        assert!(!ctx.is_liquidatable(&s).unwrap());
        s.trader = 50;
        s.reserve = 950;
        assert!(ctx.is_liquidatable(&s).unwrap());
        let w = ctx.waterfall(&s, ExitPath::Finalize, false).unwrap();
        assert_eq!((w.t_out, w.l_out, w.f_drip_out), (39, 959, 2));
    }

    fn admit(ctx: &RiskContext<'_>, s: &Portfolio, delta: i64) -> Result<Portfolio, PerpError> {
        let fill = Fill {
            market_id: 25,
            decimals: 0,
            delta,
            price: 1000,
            role: Role::Maker,
            funding: 0,
        };
        ctx.admit(
            s,
            Step {
                time: s.state_time_s,
                height: 1,
                fills: &[fill],
                aux_prices: &[],
                fee: 0,
            },
        )
    }

    #[test]
    fn admission_halts_and_initial_margin() {
        let open = market(25, 0, 1000);
        let mut closed = open;
        closed.median.flags = 0;
        let mut halted = open;
        halted.median.flags = 3;
        let mut s = state();
        assert!(admit(&context(&[open]), &s, 1).is_ok());
        assert!(admit(&context(&[open]), &s, 2).is_err());
        assert!(admit(&context(&[closed]), &s, 1).is_err());
        assert!(admit(&context(&[halted]), &s, -1).is_err());
        for sign in [1, -1] {
            s.positions = vec![position(25, 3 * sign, 1000)];
            for (delta, ok) in [(-1, true), (-3, true), (-4, false), (1, false)] {
                assert_eq!(admit(&context(&[halted]), &s, sign * delta).is_ok(), ok);
            }
        }
    }

    #[test]
    fn admission_caps_are_inclusive_even_on_reductions() {
        let markets = [market(25, 0, 1000)];
        let mut ctx = context(&markets);
        ctx.settle_scale = 100;
        ctx.liq_bond_atoms = 10;
        let mut s = state();
        s.positions.push(position(25, 1, 1000));
        s.realized_pnl_usd = 72000;
        assert!(admit(&ctx, &s, -1).is_ok());
        s.realized_pnl_usd += 1;
        assert!(admit(&ctx, &s, -1).is_err());
        s.realized_pnl_usd = -1;
        s.trader += 1;
        s.reserve -= 1;
        assert!(admit(&ctx, &s, -1).is_err());
    }

    #[test]
    fn senior_slack_and_junior_split_across_assets() {
        let mut d = Deficits {
            senior: 101,
            junior: 599,
        };
        let settle = d.sweep(10, 1, 100);
        assert_eq!(
            settle,
            Sweep {
                senior: 2,
                slack_usd: 99,
                junior: 5,
                trader: 3,
                clearing: 6,
                drip: 1
            }
        );
        assert_eq!((d.senior, d.junior), (0, 0));

        let mut d = Deficits {
            senior: 151,
            junior: 119,
        };
        let a = d.sweep(2, 1, 50);
        assert_eq!((a.senior, a.junior, a.drip), (2, 0, 0));
        let b = d.sweep(20, 10, 200);
        assert_eq!(
            b,
            Sweep {
                senior: 3,
                slack_usd: 9,
                junior: 6,
                trader: 11,
                clearing: 8,
                drip: 1
            }
        );
        assert_eq!((d.senior, d.junior), (0, 0));
    }

    #[test]
    fn reference_positive_pnl_and_penalty() {
        // First case of verify_perp_math.py check_conservation_fuzz, seed 2026123103.
        let markets = [
            market(0, 8, 12899580617910),
            market(1, 8, 4951554823),
            market(2, 6, 37727310999),
        ];
        let weights = [aux(1, 8), aux(2, 6)];
        let ctx = RiskContext {
            settle_total: 4722514931 + 1441,
            settle_scale: 100,
            aux: &weights,
            ..context(&markets)
        };
        let mut s = state();
        s.trader = 1441;
        s.reserve = 0;
        s.release_bond = 4722514931;
        s.pledge = Some(pledge());
        s.aux = vec![
            Auxiliary {
                balance: 0,
                price: 4951554823,
            },
            Auxiliary {
                balance: 1,
                price: 37727310999,
            },
        ];
        ctx.validate(&s).unwrap();
        let w = ctx
            .distribute(&s, 2213640843042, 3524649494, 0, false, false)
            .unwrap();
        assert_eq!(
            (w.t_out, w.l_out, w.f_drip_out, w.e_rel_out),
            (0, 4722516084, 288, 0)
        );
        assert_eq!((w.aux[1].junior, w.aux[1].clearing), (1, 1));
        assert_eq!(w.btc_outputs[0].value.to_sat(), 27323);
        assert_eq!(w.btc_outputs[1].value.to_sat(), 22677);
    }

    #[test]
    fn credit_expiry_and_seizure_boundaries() {
        let markets = [market(0, 8, 100_000_000)];
        let mut ctx = RiskContext {
            btc_credit_active: true,
            ..context(&markets)
        };
        let mut s = state();
        s.pledge = Some(pledge());
        s.reserve -= 10;
        s.release_bond = 10;
        let v = ctx.evaluate(&s, PriceKind::Mark).unwrap();
        assert_eq!(
            (v.raw_collateral, v.initial_equity, v.maintenance_equity),
            (50100, 45100, 47600)
        );
        ctx.btc_credit_active = false;
        assert_eq!(
            ctx.evaluate(&s, PriceKind::Mark).unwrap().raw_collateral,
            100
        );
        let p = s.pledge.as_ref().unwrap();
        for (raw, expired, seized) in [
            (329, false, 0),
            (330, false, 330),
            (49670, false, 49670),
            (49671, false, 50000),
            (50_001, false, 50000),
            (50000, true, 0),
        ] {
            s.realized_pnl_usd = -100 - raw;
            let w = ctx.waterfall(&s, ExitPath::Finalize, expired).unwrap();
            let receipt = w.receipt.unwrap();
            assert_eq!(receipt.pledge_static_hash, p.hash().unwrap());
            if seized == 0 {
                assert!(w.btc_outputs.is_empty());
                assert_eq!((receipt.status, receipt.expected_sha_outputs), (1, [0; 32]));
                assert_eq!((w.l_out, w.e_rel_out), (990, 10));
            } else {
                assert_eq!((w.l_out, w.e_rel_out), (1000, 0));
                assert_eq!(receipt.status, 2);
                assert_eq!(receipt.expected_sha_outputs, sha_outputs(&w.btc_outputs));
                assert_eq!(w.btc_outputs[0].value.to_sat(), seized);
                assert_eq!(
                    w.btc_outputs.iter().map(|o| o.value.to_sat()).sum::<u64>(),
                    50000
                );
                assert_eq!(w.btc_outputs.len(), if seized == 50000 { 1 } else { 2 });
            }
        }
    }

    #[test]
    fn recovery_uses_last_marks_and_never_seizes() {
        let mut s = state();
        s.pledge = Some(pledge());
        s.reserve -= 10;
        s.release_bond = 10;
        s.aux.push(Auxiliary {
            balance: 50,
            price: 1000,
        });
        s.realized_pnl_usd = -1099;
        s.positions.push(position(25, 1, 1000));
        let weights = [aux(25, 2)];
        let ctx = RiskContext {
            aux: &weights,
            ..context(&[])
        };
        let w = ctx
            .waterfall(&s, ExitPath::OracleHaltRecover, false)
            .unwrap();
        assert_eq!(w.aux[0].senior, 50);
        assert_eq!(w.receipt.unwrap().status, 1);
        assert_eq!((w.l_out, w.e_rel_out), (990, 10));
        s.realized_pnl_usd = -119;
        let w = ctx
            .waterfall(&s, ExitPath::OracleHaltRecover, false)
            .unwrap();
        assert_eq!((w.aux[0].senior, w.aux[0].trader), (2, 48));
    }
}
