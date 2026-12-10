# Transaction Creation
With a `Wollet` you can generate an address,
which can be used to receive some funds.
You can fetch the transactions receiving the funds using a "client",
and apply them to the wallet.
Now that the `Wollet` has a balance, it is able to craft transactions sending funds to desired destination.

The first step is constructing a `TxBuilder` (or `WolletTxBuilder`), using `TxBuilder::new()` or `Wollet::tx_builder()`.
You can now specify how to build the transaction using the methods exposed by the `TxBuilder`.

## Add a Recipient
If you want to send some funds you need this information:
* Address: destination (confidential) address provided by the receiver
* Amount: number of units of the asset (satoshi) to be sent.
* Asset: identifier of the asset that should be sent

Then you can call `TxBuilder::add_recipient()` to create an output which sends the amount of the asset, to the specified address.

You can add multiple recipients to the same transaction.

## Advanced Options
LWK allows to construct complex transactions, here there are few examples
* Set fee rate with `TxBuilder::fee_rate()`
* [Manual coin selection](manual.md)
* [External UTXOS](external.md)
* [Explicit inputs and outputs](explicit.md)
* [Send all LBTC](sendall.md)
* [Issuance](issuance.md), [reissuance](reissuance.md), [burn](burn.md)

## How the Builder Chooses Coins
Unless the caller lists the coins to spend (`TxBuilder::set_wallet_utxos()`) or drains the policy asset, the builder takes, for each asset the transaction moves, only the coins it needs: explicit coins before confidential ones, so that a transparent wallet stays transparent, and within each the larger first, so that a send spends as few coins as it can. For the asset that pays the fee, it takes coins until the amount is covered, weighs the transaction, and takes the next coin while the fee is not covered. A transaction takes no coin of an asset it does not move or pay the fee in: an issuance whose fee is paid in another asset is carried by a coin of that asset.

Change goes back to the wallet in the clear unless the transaction spends a confidential coin. For the asset that pays the fee, the builder first weighs the transaction without a change. If the inputs do not cover the outputs and that fee, `finish()` fails with `Error::InsufficientFunds`, whose `missing_sats` is the shortfall measured on that shape, in the asset it names. Otherwise it weighs the transaction with a change, and keeps the change only when it would hold at least the dust figure, in the clear or blinded. Below that there is no change, and what is left goes to the fee, so a send pays at most the cost of a change output plus the dust figure above the fee of the transaction without one. The builder never makes a coin worth less than it costs to spend. A change of an asset that does not pay the fee is kept whatever its size: it cannot go to the fee, and a node never counts it as dust.

The dust figure is the amount below which a node refuses an explicit output of the asset that pays the fee. It is the node's default dust relay fee (100 atoms of value per 1,000 bytes) on the change output's size plus the size of the input that would spend it, rounded up, then converted at the paying asset's exchange rate. At 1:1 that is 14 atoms for a P2WPKH change, 15 for P2TR and 22 for P2SH; at a rate of 0.37 it is 38, 41 and 60. The builder assumes the node runs the default dust relay fee: a node started with another `-dustrelayfee` has another figure, which the kit does not read.

Every asset's rate counts, the policy asset's included. `TxBuilder::fee_asset(asset, rate)` names the asset that pays the fee and its rate; with the policy asset (`fee_asset(policy, rate)`) the fee and the dust figure of the policy asset are priced at that rate, exactly as for any other asset, and the fee rate given to `TxBuilder::fee_rate()` is then in the same unit of value. Without a rate, the policy asset is taken at 1:1. On a chain whose fee list prices the policy asset away from 1:1, a caller gives the fee asset's rate, the policy asset's too.

A send of the whole balance less the shortfall (a "Max") spends every coin of the asset, leaves no change, and what it sends and the fee it pays add up to the balance. A send spends every coin only when it is the Max, whether the amount comes from the shortfall or is typed by hand; any other send keeps the coins it chose. The Max empties the asset: where a coin is worth less than adding it costs (its input, and the carrier a first confidential coin brings), the Max spends it anyway and the difference goes to the fee, while a send one atom smaller keeps that coin and its change. When every coin is worth more than adding it costs, the Max is the largest send the wallet can make, and one atom more is refused; beside a coin worth less than that, a send that leaves the coin behind can be larger than the Max by up to what that coin costs to add, less its value.

The fee is the fee rate on the transaction's size as the network's nodes count it. On Liquid and Liquid testnet, whose nodes accept the discount for confidential transactions, that size leaves out each confidential output's proofs. On every other network, Sequentia's, a regtest and any custom chain, it is the full size, every byte of every proof included; a transaction sized with the discount there pays the rate on a smaller size than the node counts, and is refused (`min relay fee not met`) when that fee falls under the node's minimum relay fee, as at the floor rate. `TxBuilder::enable_ct_discount()` and `TxBuilder::disable_ct_discount()` override the network's default.

A transaction that spends a confidential coin needs a blinded output to carry that coin's blinding factors, unless they cancel (as for a coin that was the only blinded output of a transaction with explicit inputs). When no output is blinded, such as a drain to an unconfidential address or a Max over confidential coins, the builder adds a carrier output; without it a node refuses the transaction with `bad-txns-in-ne-out`. The carrier is a bare `OP_RETURN` (script `6a`) whose value and asset are committed, holding 0, with no nonce. Its range proof is an exact proof of the value 0 (65 bytes), which a node accepts only on an unspendable output, so the carrier adds about 100 virtual bytes, all of them counted in the fee. It burns nothing: the payment and the fee still add up to what was spent. A node does not count it as a data output, so it sits beside a caller's data output. The kit's history and its PSET details do not count it as a burn or a recipient, and `Wollet::bump_fee_of` passes over it (the builder adds a carrier again when the bumped transaction needs one). An app tells it apart with `lwk_common::is_blinding_carrier`, which accepts only that output: script `6a`, no nonce, and a committed value whose range proof proves exactly 0. An observer learns nothing from it that the explicit outputs do not already show: with every other output explicit, they already reveal what the confidential coins held in total, per asset.

## Construct the Transaction (PSET)
Once you set all the desired options to the `TxBuilder`.
You can construct the transaction calling `TxBuilder::finish()`.
This will return a Partially Signed Elements Transaction ([PSET](https://github.com/ElementsProject/elements/blob/master/doc/pset.mediawiki)),
a transaction encoded in a format that facilitates sharing the transaction with signers.

<custom-tabs category="lang">
<div slot="title">Rust</div>
<section>

```rust,ignore
{{#include ../../lwk_wollet/tests/e2e.rs:tx}}
```
</section>

<div slot="title">Python</div>
<section>

```python
{{#include ../../lwk_bindings/tests/bindings/basics.py:tx:ignore}}
```
</section>

<div slot="title">Javascript</div>
<section>

```typescript
{{#include ../../lwk_wasm/tests/node/basics.js:tx:ignore}}
```
</section>

<div slot="title">Go</div>
<section>

```go
{{#include ../../lwk_bindings/go/basics.go:tx:ignore}}
```
</section>
</custom-tabs>

----

Next: [Sign Transaction](sign.md)
