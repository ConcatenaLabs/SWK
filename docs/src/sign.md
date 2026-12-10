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
signs every input whose presented script commits to its key (its P2WPKH or P2SH-P2WPKH, or a P2WSH
or P2SH script that holds it), segwit and wrapped-segwit inputs only, and refuses the hash types
the software signer refuses (`none` in any combination, and `single` with no output at its index).
Use it only on a transaction you built, or after the wallet's reading named that input.

### What the reading cannot know

The reading recognises a key of the wallet's from what the wallet knows: its descriptor, the
fingerprint written beside the key, the path written beside it, and the scripts it has derived.
Two cases fall outside that:

* A key of the wallet's at an index the wallet has never derived, written beside a foreign
  fingerprint and another path. The reading shows such an input as nobody's, and the raw-secret
  signer holding that key signs it in a P2WSH with `CHECKSIG`, a P2WSH multisig, a bare P2SH
  multisig, a P2SH-P2WSH multisig and the key's own P2WPKH. The software signer, and the signers
  limited by `Wollet::own_inputs` and `Wollet::signing_scope`, sign none of them.
* A wallet built from a descriptor whose keys carry no key origin. The reading then compares the
  account key's own fingerprint, while the software signer signs by the master fingerprint: a key
  of the same seed outside the descriptor is shown as nobody's and `Signer.sign` signs it. A wallet
  built from the signer's own descriptor, which carries the origin, refuses the same PSET.

So: build the wallet from the signer's own descriptor (`Signer::wpkh_slip77_descriptor` and the
like), show the user the reading, and sign with a signer limited to what that reading names rather
than with `Signer.sign` or `SecretKey.sign`. Which call does that depends on the binding:

* JavaScript: `Signer.signOwn` for a transaction the wallet built, `Signer.signScoped` for one
  built by anyone else.
* Rust: `Wollet::own_inputs` or `Wollet::signing_scope` names the inputs, and
  `SwSigner::sign_filtered` signs only those.
* Python, Kotlin, Swift and Go: no scoped signer yet.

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
Once you have performed enough validation, you can call `Signer::sign`.
Which adds signatures from `Signer` to the PSET.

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
