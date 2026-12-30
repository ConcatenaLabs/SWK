# Update the Wallet
The fact that `Wollet` does have access to internet is a deliberate choice.
This allows `Wollet` to work offline, where they can generate addresses.

The connection is handled by a specific component, a Blockchain **Client**.
Blockchain clients connect to the specified server a fetch the wallet data from the blockchain.

LWK currently support 3 types of servers:
* Electrum Servers
* Esplora Servers
* Waterfalls Servers

To delve into their differences and strength points see our [dedicated section](clients.md).

## Create a Client
In this guide we will use an `EsploraClient`.

You can create a new client with `EsploraClient::new()`, specifying the URL of the service.

## Scan the Blockchain
Given a `Wollet` you can call `EsploraClient::full_scan()`,
which performs a series of network calls that scan the blockchain to find transactions relevant for the wallet.

`EsploraClient::full_scan()` has a stopping mechanisms that relies on BIP44 GAP LIMIT.
This might not fit every use cases.
In case you have large sequences of consecutive unused addresses you can use
`EsploraClient::full_scan_to_index()`.

### Long histories

Esplora paginates only confirmed transactions. `/address/:address/txs` returns at most 50 unconfirmed transactions per address, and no endpoint pages beyond that limit. Additional pending transactions can be absent from the wallet until they confirm. For [high-volume addresses](clients.md#esplora), count only confirmed transactions as complete.

An Esplora or Waterfalls server answers an address's history in pages, and the history can change between two page requests: a transaction arrives, a block is mined or reorganised away. So the client reads a history longer than one page twice. It keeps the second reading when it contains the first, entry for entry and page for page, with only unconfirmed transactions added; otherwise it reads again, after a pause of 250 ms that doubles each time. After five readings that disagree (the first and four restarts) the scan fails with `HistoryKeptChanging` and applies nothing; scan again.

What this guarantees, as measured on small histories with changes between requests: no single change and no pair of changes loses a transaction the address held throughout. Three block events between the requests of one scan can lose a transaction that moves between a block and the mempool: a block reorganised away, its transaction mined again, and that block reorganised away in turn leave the transaction, confirmed at the start and unconfirmed at the end, out of the scan until the next scan reads it. Transactions only arriving in the mempool cost no restart; an address whose unconfirmed transactions are replaced at every request ends in `HistoryKeptChanging`.

Reading twice costs one request for a history of one page, and about twice the pages for a longer one.

### Limits on a request
The client reads an answer piece by piece, up to 128 MiB natively and in wasm alike (`wasm-streams` streams the fetch body in wasm), and refuses a larger answer with `ResponseTooLarge`; an answer that is not UTF-8 text is refused with `ResponseNotUtf8`. The largest honest answers are an Esplora address's first answer (up to 75 transactions in full) and a Waterfalls descriptor page (about 42 MB with the server's defaults). Each request in flight buffers at most the cap (clamped to `Content-Length` when declared, temporarily holding up to half again as much while a growing buffer moves, plus the parsed structures while decoding JSON): one request at a time, or as many as the builder's `concurrency` (1 by default) where the client asks for many at once (transactions, headers, Esplora histories). The first of those that fails ends its batch, since it fails the scan. Unsuccessful HTTP responses (other than Waterfalls' 422 recipient-rotation response, which is handled by the caller) read at most 64 KiB for their diagnostic message (truncated to 500 characters). Every wasm request, the token request of an authenticated server included, is also bounded in time: the builder's `timeout` (at least 1 second), or 60 seconds when it sets none. Past that bound, waiting for headers or reading a body that keeps arriving — an error response's body included, in browsers and under node alike — stops and fails with `RequestTimedOut`. Natively the builder's `timeout` applies to every request in the same way, and no timeout applies when it sets none.

## Apply the Update
`EsploraClient::full_scan()` fetches, parses, (locally) unblind and serialized the fetched data in returned value, an `Update`.
The `Update` can be applied to the `Wollet` using `Wollet::apply_update()`.

After applying the update the wollet data will include the new transaction downloaded,
for instance more transactions can be returned and balance can increase (or decrease).

<custom-tabs category="lang">
<div slot="title">Rust</div>
<section>

```rust,ignore
{{#include ../../lwk_wollet/tests/e2e.rs:client}}
```
</section>

<div slot="title">Python</div>
<section>

```python
{{#include ../../lwk_bindings/tests/bindings/basics.py:client:ignore}}
```
</section>

<div slot="title">Javascript</div>
<section>

```typescript
{{#include ../../lwk_wasm/tests/node/basics.js:client:ignore}}
```
</section>

<div slot="title">Go</div>
<section>

```go
{{#include ../../lwk_bindings/go/basics.go:client:ignore}}
```
</section>
</custom-tabs>

----

Next: [Create a transaction](tx.md)
