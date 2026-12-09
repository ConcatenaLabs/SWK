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

Change goes back to the wallet in the clear unless the transaction spends a confidential coin. When nothing is left there is no change output. An explicit change in the asset that pays the fee, below the amount a node refuses as dust, is added to the fee instead. That amount is the node's own: its default dust relay fee (100 atoms per 1,000 bytes) on the change output's size plus the size of the input that would spend it, rounded up, and converted at the fee asset's exchange rate when the fee is paid in another asset. For a P2WPKH change it is 14 atoms of the policy asset, for P2TR 15 and for P2SH 22. A node never counts a confidential value or an output of any other asset as dust, so a blinded change, and change in an asset that does not pay the fee, are kept whatever their size.

When the wallet does not hold enough, `finish()` fails with `Error::InsufficientFunds`, whose `missing_sats` is the shortfall in the asset it names, the fee included, whichever asset pays the fee. A send of the whole balance less that shortfall is the largest the wallet can make (a "Max"): nothing is left, so it has no change output, and what it sends and the fee it pays add up to the balance.

A transaction that spends a confidential coin needs a blinded output to carry that coin's blinding factors, unless they cancel (as for a coin that was the only blinded output of a transaction with explicit inputs). When no output is blinded, such as a drain to an unconfidential address or a Max over confidential coins, the builder adds a carrier output; without it a node refuses the transaction with `bad-txns-in-ne-out`. The carrier is a bare `OP_RETURN` (script `6a`) holding 0, with its value and asset committed and no nonce, as the Elements wallet makes it. It burns nothing and needs no change in the amounts an app shows: the payment and the fee still add up to what was spent. Its range proof states the value openly, which a node accepts only on an unspendable output, so it adds about 100 virtual bytes. A node does not count it as a data output, so it sits beside a caller's data output. An app tells it from a payment by its script and its committed value. An observer learns nothing from it that the explicit outputs do not already show: with every other output explicit, they already reveal what the confidential coins held.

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
