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
Unless the caller lists the coins to spend (`TxBuilder::set_wallet_utxos()`) or drains the policy asset, the builder takes, for each asset the transaction moves, only the coins it needs: explicit coins before confidential ones, so that a transparent wallet stays transparent, and within each the larger first, so that a send spends as few coins as it can. For the asset that pays the fee, it takes coins until the amount is covered, weighs the transaction, and takes the next coin while the fee is not covered.

Change goes back to the wallet in the clear unless the transaction spends a confidential coin. Change at or below 294 atoms of the policy asset (or their value in the fee asset) would be refused by a node as dust, so it is added to the fee and no change output is made.

When the wallet does not hold enough, `finish()` fails with `Error::InsufficientFunds`, whose `missing_sats` is the shortfall with the fee included. A send of the whole balance less that shortfall is the largest the wallet can make (a "Max"): it has no change output, and the fee it pays is the shortfall.

A transaction that spends a confidential coin needs a blinded output to carry that coin's blinding factors, unless they cancel (as for a coin that was the only blinded output of a transaction with explicit inputs). When every output would otherwise be in the clear, such as a drain to an unconfidential address or a Max whose change was folded into the fee, the builder adds a blinded bare `OP_RETURN` holding one atom of the fee's asset. Without it a node refuses the transaction with `bad-txns-in-ne-out`.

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
