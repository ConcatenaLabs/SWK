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

Build the wallet from the signer's own descriptor, such as `Signer::wpkh_slip77_descriptor`.
Show the user the reading and sign only the inputs it names. Both `Signer` and `SecretKey`
support the scoped calls below. Their plain `sign` methods sign every input they can.

| Binding | Wallet inputs | Sign a wallet-built PSET | Read a third-party PSET | Sign after approval |
| --- | --- | --- | --- | --- |
| Python | `own_inputs` | `sign_own` | `signing_scope` | `sign_scoped` |
| Kotlin | `ownInputs` | `signOwn` | `signingScope` | `signScoped` |
| Swift | `ownInputs` | `signOwn` | `signingScope` | `signScoped` |
| JavaScript | selected by `signOwn` | `signOwn` | `signingScope` | `signScoped` |
| Go | `OwnInputs` | `SignOwn` | `SigningScope` | `SignScoped` |
| Rust | `Wollet::own_inputs` | `SwSigner::sign_filtered` | `Wollet::signing_scope` | `SwSigner::sign_filtered` |

**Never call `sign_own` on a PSET you did not build yourself.** It trusts supplied key
origins and can sign an issuance on a wallet coin. Use `sign_scoped` for third-party PSETs.

For a wallet-built PSET, `signer.sign_own(wollet, pset, allowed)` selects the wallet's
inputs itself. To inspect the indices separately, use `wollet.own_inputs(pset)`.

For a PSET from a site, counterparty or coordinator, use the following steps.
The calls use Python spelling. Pass an empty list for `allowed` unless you need one
of the additional hash types described below.

1. Parse the JSON returned by `wollet.signing_scope(pset, allowed)`. If `refusal` is
   non-null, stop and use `refusal.code` to explain why.
2. Show the reading, including which inputs and outputs the signatures cover. Amounts
   are decimal strings in atoms. Blinded outputs marked `hiddenToWallet` are excluded
   from the balance.
3. After approval, call `signer.sign_scoped(wollet, pset, allowed, digest)` with the
   **digest from the reading the user saw** and the same list. The signer reads the PSET
   again, ignoring supplied key origins. It refuses a changed reading (`digest-mismatch`)
   or an incomplete set of new signatures (`not-all-signed`). The returned PSET has its
   key origins removed.

`SecretKey.sign_scoped` succeeds only when every wallet coin spent by the PSET is locked
to that one key.

In Rust, pass the selected indices and allowed hash types to `SwSigner::sign_filtered` or
`sign_with_seckey_filtered`. For a third-party PSET, call `lwk_wollet::strip_key_origins`
before reading, check the scope digest again before signing, and use `Wollet::add_details`
to restore the wallet's own origins. Check the signature count against the number of signed
coins in the scope and strip key origins again before returning the PSET.

### Handling refusals in Python, Kotlin and Swift

`signing_scope` returns JSON for both a reading and a refusal. When `sign_own` or
`sign_scoped` refuses the scope or sighash, it raises a generic error whose `msg` contains
`{"refusal":{"code":...}}`. The same envelope applies to digest and completeness refusals
from `sign_scoped` (`digest-mismatch` and `not-all-signed`).

| Language | How to get the raw JSON string |
| --- | --- |
| Python | Use `except LwkError.Generic as e:` and read `e.msg`. `str(e)` includes the `msg=` prefix and quotes. |
| Kotlin | Use `catch (e: LwkException.Generic)` and read `e.msg`. `e.message` includes the `msg=` prefix. |
| Swift | Use `catch LwkError.Generic(msg: let msg)` and read `msg`. |

Only treat a message as a refusal if it parses as JSON with a `refusal.code` field.
Wallet lock errors and other signing errors carry plain messages. In particular, if
`sign_own` adds no new signature, it returns the plain error `No signature added`,
just like JavaScript's `signOwn`.

### Hash types

The PSET names the hash type of each signature. `SecretKey.sign` signs `all` only.
`Signer.sign` also supports `default` for taproot. Both types cover every input and output.
If an input they would sign asks for another type, these calls refuse to sign anything.

`single` and `anyonecanpay` leave the rest of the transaction to whoever holds the PSET,
so a caller that needs one names it in the calls above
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
above). The examples below use a transaction the wallet built itself. The Python example
uses `sign_own`. The plain `sign` calls in the other examples sign every input the signer can.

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
