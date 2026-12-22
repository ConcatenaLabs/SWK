# Transaction Signing
Once you have created a PSET now you need to add some signatures to it.
This is done by the `Signer`,
however the signer might be isolated,
so we need some mechanisms to allow the signer to understand what is signing.

## Get the PSET details
This is done with `Wollet::get_details()`, which returns:
* missing signatures and the respective signers' fingerprints
* net balance, the effect that transaction has on wallet (e.g. how much funds are sent out of the wallet)

If the `Signer` fingerprint is included in the missing signatures,
then a `Signer` with that fingerprint expected to sign.

An input that carries one of the wallet's keys on a script that is not the wallet's is refused:
a signer of the wallet would sign it, so it is not shown as someone else's. The key is the
wallet's when the key itself is one the wallet knows, whatever fingerprint is written beside it,
or when the wallet's fingerprint is written beside it and the written path does not derive a
different key from the wallet's descriptor. A path outside the descriptor's derivation (another
account of the same seed) cannot be checked, and the fingerprint is enough there.

The raw-secret signer (`sign_with_seckey`, `SecretKey.sign` in the bindings) knows no wallet. It
signs an input when its key is listed in the input's key origins (`bip32_derivation`), the input
has a `witness_utxo`, and that output's script commits to the key: the key's P2WPKH or
P2SH-P2WPKH, or a P2WSH, P2SH-P2WSH or legacy P2SH whose script holds the key. A listed key under
bare P2PKH or P2PK, or under any other script, is left unsigned. It refuses the hash types the
software signer refuses (below).

### What the reading cannot know

The reading recognises a key of the wallet's from what the wallet knows: its descriptor, the
fingerprint written beside the key, the path written beside it, and the scripts it has derived.
Two cases fall outside that:

* A key of the wallet's at an index the wallet has never derived, written beside a foreign
  fingerprint and another path. The reading shows such an input as nobody's, and the raw-secret
  signer holding that key signs it in a P2WSH with `CHECKSIG`, a P2WSH multisig, a bare P2SH
  multisig, a P2SH-P2WSH multisig and the key's own P2WPKH. The software signer, and either
  signer's scoped call below, sign none of them.
* A wallet built from a descriptor whose keys carry no key origin. The reading then compares the
  account key's own fingerprint, while the software signer signs by the master fingerprint: a key
  of the same seed outside the descriptor is shown as nobody's and `Signer.sign` signs it. A wallet
  built from the signer's own descriptor, which carries the origin, refuses the same PSET.

Two more limits, where the reading refuses or does not claim an input no signer of the wallet
signs:

* A descriptor with two keys of one seed (a 2-of-2 of two accounts, say). A stranger's key
  written beside the wallet's fingerprint, on a path one of the two keys derives, is refused as
  one of the wallet's keys on a script that is not the wallet's, although no signer signs it: the
  other key cannot check that path, and for it the fingerprint is enough.
* A taproot input is read as the wallet's by its key path only. The kit does not parse a
  descriptor with script paths, and the software signer signs key paths only.

So: build the wallet from the signer's own descriptor (`Signer::wpkh_slip77_descriptor` and the
like), show the user the reading, and sign with a scoped call, of either signer: one that signs
only the inputs that reading names. `Signer.sign` and `SecretKey.sign` sign every input they can.
The scoped calls, by binding:

* JavaScript: `signOwn` for a transaction the wallet built, `signScoped` for one built by anyone
  else, on `Signer` and on `SecretKey`.
* Rust: `Wollet::own_inputs` or `Wollet::signing_scope` names the inputs, and
  `SwSigner::sign_filtered` or `sign_with_seckey_filtered` signs only those.
* Python, Kotlin, Swift and Go: `Wollet.own_inputs` names the inputs of a transaction the wallet
  built, and `Signer.sign_inputs` or `SecretKey.sign_inputs` signs only those. These bindings
  have no reading that names the inputs to sign of a PSET built by anyone else.

### Hash types

The PSET names the hash type of each signature. `Signer.sign` and `SecretKey.sign` sign `default`
and `all` only, which cover every input and output; when an input they would sign asks for any
other type they refuse, and sign nothing. `single` and `anyonecanpay` leave the rest of the
transaction to whoever holds the PSET, so a caller that needs one names it in the calls above
(`allow_sighash`, `allowed`), in Rust also in `AnySigner::sign_allowing`, and on the command line
with `signer sign --allow-sighash`. A [LiquiDEX](liquidex.md) maker does. `none` in any
combination, `single` with no output at its index, and a type with the rangeproof flag are never
signed.

The balance can be shown to the user or validated against the `Signer` expectations.

It's worth noticing that `Wollet`s can work without internet,
so offline `Signer`s can have `Wollet`s instance to enhance the validation performed before signing.

<custom-tabs category="lang">
<div slot="title">Rust</div>
<section>

```rust,ignore
{{#include ../../lwk_wollet/tests/e2e.rs:pset-details}}
```
</section>

<div slot="title">Python</div>
<section>

```python
{{#include ../../lwk_bindings/tests/bindings/basics.py:pset-details:ignore}}
```
</section>

<div slot="title">Javascript</div>
<section>

```typescript
{{#include ../../lwk_wasm/tests/node/basics.js:pset-details:ignore}}
```
</section>

<div slot="title">Go</div>
<section>

```go
{{#include ../../lwk_bindings/go/basics.go:pset-details:ignore}}
```
</section>
</custom-tabs>

## Sign the PSET
Once you have performed enough validation, sign with a scoped call, which adds the signer's
signatures to the inputs the reading named and to no other (the call in each binding is listed
above). `Signer::sign`, used in the examples below on a transaction the wallet built itself,
signs every input the signer can, whatever the reading showed.

Once the PSET has enough signatures, you can broadcast to the Liquid Network.

<custom-tabs category="lang">
<div slot="title">Rust</div>
<section>

```rust,ignore
{{#include ../../lwk_wollet/tests/e2e.rs:sign}}
```
</section>

<div slot="title">Python</div>
<section>

```python
{{#include ../../lwk_bindings/tests/bindings/basics.py:sign:ignore}}
```
</section>

<div slot="title">Javascript</div>
<section>

```typescript
{{#include ../../lwk_wasm/tests/node/basics.js:sign:ignore}}
```
</section>

<div slot="title">Go</div>
<section>

```go
{{#include ../../lwk_bindings/go/basics.go:sign:ignore}}
```
</section>
</custom-tabs>

----

Next: [Broadcast a Transaction](broadcast.md)
