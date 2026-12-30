# lwk_paylock

The swap of a Sequentia asset for an ordinary on-chain bitcoin payment, over the
chains. The seller locks the asset so that it opens for the buyer on a proof that
the buyer paid the seller's Bitcoin address; there is no hash lock and no Bitcoin
script. The rule is specified in the node's
[`doc/sequentia/bitcoin-payment-proof.md`](https://github.com/ConcatenaLabs/Sequentia/blob/master/doc/sequentia/bitcoin-payment-proof.md),
section 8; the scripts, the proof record and the transactions are built by
`lwk_wollet::btc::paylock`, which has no I/O and also builds for wasm.

This crate adds what needs the chains:

- `SeqChain` and `BtcChain`: the reads a swap needs from a Sequentia node and a
  Bitcoin daemon, over JSON-RPC.
- `complete_claim`: a claim the buyer signed before paying, completed with a
  proof of its payment linked to the lowest anchor the Sequentia chain recorded
  at or above the payment. No key is needed, and the claim's transaction id does
  not change.
- `activation`: whether the node's next block is under the rule the swap needs, read
  from `getdeploymentinfo` (`btc_payment`). An entry the node does not report is not
  active, and a product then keeps the swap it had.
- `SeqChain::lock_reasons`: what only the chains can tell a buyer about a mined lock
  before it pays.
- `service`: the completion service.
- `paylock`: one command for every step, for products written in another
  language and for the operator of a completion service.

The Sequentia node must watch Bitcoin (`-validateanchor=1`) and keep a
transaction index (`-txindex=1`).

## The swap

1. **Terms.** Both sides agree the asset, its amount, the price in satoshis, the
   buyer's key, the seller's key and a fresh receiving key of the seller's.
   `paylock terms` sets the floor `F` one below the Sequentia tip's anchor and the
   deadline `D` to Bitcoin's tip plus 6, with `R = D`. There is no wait.
   It first reads activation: unless the node reports the rule active for its
   next block, it answers `"payment_lock": false` with no lock and no receiving
   address, and the product keeps today's swap.
2. **The lock.** The seller's wallet pays the asset to the lock's script, from
   its own coins, without signalling replacement. When block producers do not
   accept a fee in the asset sold, the seller can add a fee pot
   (`--fee-pot-asset`, `--fee-pot-atoms`): a second output of the lock
   transaction, to the same script, in an accepted asset, priced into the
   offer.
3. **The buyer's check.** `paylock check-lock` runs the buyer's own checks (the
   lock's script leaf for leaf, the asset and amount in the clear, `F` not above
   the lock's anchor, `D` far enough ahead and at most 1,008 blocks above
   Bitcoin's tip, the lock spanning at most 1,008 blocks), what the chains say of it, and that
   the claim can pay its fee in an asset the node accepts (`getfeeassetinfo`):
   the locked asset, the fee pot, or a coin of the buyer's own named with
   `--fee-coin`. The buyer pays only when it answers `payable: true`.

   The chains must say all of this, and what the node does not report counts
   against the lock:

   - the block after the lock's is certified (`getblockheader`'s `posstatus` is
     `certified` or `final`; `poscertified` is always false once explicit
     finality is active);
   - the tip is live (`getposfinality`: a standing anchor, an operational chain,
     no unresolved conflict);
   - the lock's anchor is on the best chain of the buyer's own Bitcoin daemon;
   - no transaction in the lock's unburied ancestry (blocks anchored fewer than
     7 Bitcoin blocks below Bitcoin's tip) can fail for good after a Bitcoin
     reorganization: a payment-proof claim, a peg-in, a stake or issuer record (or
     the spend of one) or a block reward. Nor does any of them move an asset an
     issuer can freeze, other than the one sold: one atom of a token of the seller's
     own would let it freeze the lock out after a reorganization. So a seller that
     relocks what it just bought waits about an hour, or funds the lock from older
     coins. `paylock check-funding --asset <the asset sold>` tells it which.
4. **The claim and the cancel.** `paylock sign-claim` signs the claim at the
   going fee and at the top tier (section 8.5). The fee is paid in the asset
   being moved, or from the fee pot (`--fee-pot`, spent beside the lock with the
   same proof), or from a coin of the buyer's own (`--fee-coin`): then the
   command first answers unsigned `templates`, the buyer's wallet signs the
   coin's input of each, and the same command with `--wallet-signed` adds the
   claim's signature. It refuses a fee in an asset the node does not accept.
   Run it once per fee asset to sign tiers in two, so that an asset dropped
   from the producers' lists before the claim is mined leaves a tier that is
   still accepted; the buyer's wallet keeps a fee coin unspent until the claim
   is mined or the refund is valid. The buyer's Bitcoin wallet makes the
   payment without sending it, and signs the cancel that `paylock cancel`
   builds. All of them go to the completion service.

   **The payment is at most 400 bytes without its witness**: seven ordinary
   (P2WPKH) inputs and two outputs fit, eight do not. The fee tiers are priced
   for the claim that proves such a payment: a proof of 1,584 bytes (the payment,
   a merkle branch of 14 levels, for a Bitcoin block of up to 16,384
   transactions, and two linking headers; `PRICED_PROOF_BYTES`). A heavier
   payment makes a heavier claim, whose fee rate is lower than its tiers were
   priced for: it may not relay at the going tier, and the top tier no longer
   costs a seller more than the swap is worth to keep out. `paylock cancel`
   (and the library's `cancel_template` and `check_own_payment`) refuse a
   heavier payment; a wallet pays from fewer inputs instead. A wallet sizes the
   going fee for the same claim: `claim_vsize(claim, PRICED_PROOF_BYTES)`
   virtual bytes at the going rate, with headroom.
5. **The payment**, an ordinary Bitcoin transaction to the receiving address, with
   `nLockTime` at least `F`, so that no Bitcoin reorganization can mine it where it
   would pay the seller and open nothing. `paylock check-payment` refuses one
   without it.
6. **Completion.** Once a Sequentia block anchors at the payment's height or
   above, the service attaches the proof and submits the claim. The swap is
   done when the claim's block is final.
7. **Or the refund.** If no claim is mined, the seller's `paylock sign-refund`
   is valid 60 blocks after the first block anchored at `D`. It refuses to sign
   while a payment to the receiving address that a proof can carry is mined
   above `F` and at most `D`: that payment is a buyer's, and its claim can still
   be mined. One no proof can carry opens nothing and does not hold it back. Its fee, too,
   comes from the locked asset, the fee pot or a coin of the seller's own.

## The completion service

```sh
PAYLOCK_SEQ_URL=http://127.0.0.1:<port> PAYLOCK_SEQ_COOKIE=<datadir>/<chain>/.cookie \
PAYLOCK_BTC_URL=http://127.0.0.1:<port> PAYLOCK_BTC_COOKIE=<datadir>/.cookie \
  paylock serve --data <dir> --listen 127.0.0.1:<port> [--token-file <file>] [--max-jobs 1000] \
    [--jobs-per-client 50] [--watch-depth 6] [--watch-every 30] \
    [--allow-unreported-finality]
```

A claim is `final` only when the node reports its block proved final (`posfinal`),
on a chain in order. A node older than that field, or a proxy that drops it, shows
nothing final: the claim is still sent and mined, its job stays `mined`, and the
job's note says the field is missing. A Sequentia node also leaves the field out
below the height its chain's finality proofs start at. For such a chain only,
`--allow-unreported-finality` takes the finalized height alone where the field is
missing; the service says so on standard error when it starts.

Beyond loopback it refuses to start without `--token-file`; every request then
carries `Authorization: Bearer <token>`. A request's client is the peer's
address (an IPv6 address by its /64); behind a reverse proxy on the same host
(the peer is loopback) it is the last address in `X-Forwarded-For`, the one that
proxy wrote.

Each connection is served on a thread of its own, one request per connection,
under deadlines: the request line and headers within 5 seconds, the whole
request within 10 (`408` beyond). A body needs `Content-Length` (`411`) of at
most 512 KiB (`413`). The service serves 256 connections at once. One address
holds at most 16 of them (`429` beyond; behind the proxy, the client its
headers name), and the last 32 go only to an address holding none. A
connection that has sent no headers is idle: a new one from its own address
takes its place when that address holds its share, and when every slot is
taken a new one takes the place of the oldest idle one (idle for a second) of
the address holding the most; with none idle it is answered `503`. A client
may be sending four bodies at a time (`429` beyond). Every refusal is a JSON
answer the client reads: what it sent is read before the connection closes.
So a slow or crowding client holds only its own connections, and reads and
other posts are answered meanwhile.

It holds no key. A buyer's wallet hands its job over before it broadcasts its
payment:

```json
{"terms": {...}, "lock": "<txid>:<vout>", "claims": ["<going tier>", "<top tier>"],
 "payment_hex": "<signed payment>", "cancel": "<signed Bitcoin transaction>"}
```

to `POST /jobs`, and reads its state at `GET /jobs/<id>` (`waiting`, `pooled`,
`mined`, `final`, `cancelled`, `never`, `refunded`). The claims may be tiers in
two fee assets. `cancels` may carry several cancels. `payment` (a Bitcoin
transaction id) may stand in for `payment_hex` once the payment is broadcast:
it is only a hint, to take the payment from the daemon's mempool.

A wallet without nodes of its own also asks the service two things, neither of
which changes anything there. `POST /check-lock` with `{"terms", "lock"}` answers
what `paylock check-lock` does, and once the lock is mined `lock_tx`,
`lock_anchor`, `anchor_hash` and `btc_tip`, so the wallet repeats by itself every
check that takes no node. `POST /check-funding` with `{"txids", "asset"}` answers
`{"ok", "refused"}`, what `paylock check-funding` does, for a seller choosing coins.
The wallet takes the service's word for the rest (the certified child, the live
tip, the ancestry), so it should ask more than one operator.

A seller hands the service its refund before it sends the lock, so the asset comes home
whatever becomes of the seller's records: `POST /refunds` with `{"terms", "lock", "lock_tx",
"refunds", "note"}`. The refund needs the buyer's key, which a recovery phrase cannot
rebuild. `lock_tx` is the lock's signed transaction, which shows that the terms make this
lock; `refunds` are one to four refunds signed at rising fees; `note` is up to 1,024 bytes
of the wallet's own, in hex, sealed to a key of its own. Each refund must spend the lock
through the refund leaf with the seller's signature, so only the seller can post one. It
is on disk before the answer (`{"id", "held"}`): a wallet sends its lock on that answer.

The service sends the refund once it is due (60 Sequentia blocks after the first one
anchored at `D`) and no payment is mined in the lock's heights, the next fee when one is
refused or waits ten minutes in the mempool, and again after a reorganization. It never
sends one against a payment, and looks for one again each time before it sends.
`GET /refunds/<txid>:<vout>` answers `{"state", "refund_txids", "note"}` (`waiting`,
`paid`, `sent`, `refunded`, `spent`) and none of the terms. A wallet restored from its
phrase finds its locks in its own history, opens the notes, and follows each sale to its
end. A sale is kept for 30 days after it ends, and for three hours when its lock never
appears and its deadline has passed. A lock that waits in the mempool, or that a node
behind the chain does not show, is never a reason to forget it. `GET` adds `"problem"`
when the last look stopped at one. The service refuses a sale, before its lock is sent,
whose lock spans more than 1,008 Bitcoin blocks or a buyer would refuse for an asset it
moves, and refunds whose fee block producers do not accept. A refund paying its fee from a
pot or a coin is not taken: it has a second input. Refunds count toward `--jobs-per-client`, and 10,000 are kept at once.

**The buyer's notice.** The seller locks first, so a buyer who never pays holds the asset for
hours at no cost. Before it locks, a seller may ask the buyer to name the bitcoin outputs it
will pay from and to sign, with the key that owns each, that they are set aside for this one
lock and this seller (BIP-322, `lwk_wollet::btc::notice`). It moves no bitcoin and asks the user
nothing. `paylock notice` gives a node's wallet what to sign; `paylock check-notice` says why a
seller should not lock, given the notices it knows, its own and those other sellers showed it.
It asks the seller's own two nodes (the Bitcoin one needs no transaction index) and refuses an
output that

- is spent, is not the signer's, or does not cover the price;
- is set aside for a lock still open, or came from one that is. What confirmed before the
  oldest open lock cannot have, and is accepted without a look; the rest is followed back to
  that height, over 25 transactions (`--trace`) and 24 blocks (`--window`) at most, however
  many hops it made. What cannot be followed is refused only with `--surge`, for a seller that
  is being flooded;
- was set aside for a lock nobody paid, or was returned by that swap's own cancel, for 24 hours
  after its deadline (`--cooldown`). Nothing further along is followed.

A paid swap frees its bitcoin once the payment is in a block. A notice counts only when the
output's owner signed it and its lock is on the chain (or was announced in the last two
minutes), so nobody can set aside another's bitcoin.

The Sequentia node must be fully synced and hold four outgoing connections on a
public network: with fewer it reports `chain_operational: false`, and no lock is payable.

There is one job per lock, named by the lock. Every post for a lock merges into
its job and never takes a place of its own: claims it lacks are added, and so
are payments and cancels. So a client that posts the buyer's claims first, with
a made-up payment id, no payment, a subset of the claims or no cancel, holds
nothing of the buyer's out.

The claim needs nothing a client posts besides the claims. The payment is a
transaction mined above `F` and at or below `D` that pays the terms' receiving
script at least the price, whoever made it and whatever coins it spends, since
that is what the claim accepts, **and whose completed claim the node accepts**.
Any such transaction a proof can carry is a candidate: one that is not a
coinbase and is, without its witness, neither 64 bytes long nor above 100,000
bytes (the specification's section 4.1). A paying transaction outside those
bounds (a miner can mine one Bitcoin would not relay) opens nothing and is no
candidate; a read shows its height as `unprovable_payment_height`.

The candidates are tried in turn, across the whole window: a payment handed
over first, then the rest by the lightest proof they make. Each is tried at
every tier the buyer signed, cheapest first. A refusal for the claim's weight
(`min relay fee not met`, `mempool min fee not met`, `mempool full`, `tx-size`:
the only refusals that depend on which payment the claim proves) moves to the
next tier; refused at every tier, the candidate is passed over, with every one
whose proof would be as heavy, and the next is tried in the same round. A
candidate is passed over only for that, and comes back only once what refused
it can have changed. Each tier's refusal keeps the node's floors as read before
that tier's claim was sent (for the first tier just before it, for each later one
once the tier before it was refused) and again once it was refused: the relay
floor (the higher of the mempool's minimum and the relay minimum) and every
accepted fee asset with its rate. When the two reads agree, that is the reading the claim was
refused at, and the candidate comes back as soon as a read differs from it in any
way: a floor up or down, any asset's rate, an asset accepted or dropped. When they
differ, or one could not be made, the reading that refused it is not known, and the
candidate comes back at the next read; that try's refusal records a reading of its
own. No arithmetic on the refusal's figures decides a retry (they only order the
retries), and a claim is never tried again at the very reading that refused it,
when that reading is known, so it costs at most one try for each change of the
floors. A tier refused for want of room (`mempool full`) depends on what else the
mempool holds, not on the floors, so it also comes back as Sequentia blocks are
mined, whatever the floors read: at the first block after the refusal, then after
2 blocks, then every 4 while the mempool stays full. That is at most one try a
block for each such tier, and only while a node is full, which takes transactions
paying its floor, mined and paid for. It also comes back once an asset the node
did not accept, in which a tier is signed, is accepted. A claim refused for its
size at every tier never comes back. A block arriving changes no floor, so it
brings back nothing refused for its fee rate alone. When no tier is in an asset
the node accepts, every candidate is passed over until one is. A reorganization
of either chain (of Bitcoin below the scan's place, or a Sequentia block replaced
at a height already seen) drops everything passed over. So does one while the
service is stopped: each candidate passed over keeps the Sequentia block it was
passed over at, and the first round after a start tries again every one whose
block is no longer on the node's best chain or is not known (with more than 1,000
blocks to look up, every one, once). Anything else that keeps a
claim from being made waits on the chain and never passes a payment over: no
Sequentia block anchored at the payment yet, the Bitcoin daemon and the node's
anchors not agreeing (or the daemon switching branches between reading a block
and its headers), the lowest recorded anchor more than 2,016 blocks above the
payment. A refusal that does not depend on the payment (the lock spent, a
conflicting spend pooled, the fee's asset) would meet every candidate alike,
and is retried. A read shows `candidates`, `passed_over` (each with the node's
reason), and `payment_claimed`: whether the node accepted a claim proving
`payment_height`'s payment. A payment handed over is held so that its cancels
are: a cancel spends exactly the coins of a payment held.

Intake checks what it is handed against the chains before holding any of it,
and refuses what fails, whoever posts it:

- a new job's lock must be an unspent output of the Sequentia chain paying the
  terms' lock script, asset and atoms (or already spent by one of the job's own
  claims): a job costs a real lock. A post for a held lock must name terms that
  make the same lock;
- every claim must spend the lock through the terms' claim leaf and carry the
  buyer's signature over that very transaction; a fee coin's input must be a
  signed P2WPKH spend;
- a signed payment must pay the terms' receiving script at least the price.
  The Bitcoin daemon judges it: one whose signatures fail is refused; one it
  accepts is broadcast at once (the buyer is about to), and is then held as
  vouched for, as is one the daemon already pools or has mined. Such a payment
  is real coins paying the seller, and a post carrying one is never refused for
  a limit. One the daemon cannot check yet (its parent is not broadcast) is held
  unvouched, up to eight in a job and two from one client; beyond that the
  answer is `429`, and the wallet posts it again once the parent is broadcast,
  when it is checked and held whatever else the job holds. Every round checks
  an unvouched payment again: once the daemon's mempool holds a paying
  transaction spending its coins, or accepts the copy held, it is vouched for;
  a copy whose signatures fail never takes its payment's cancels with it;
- a cancel must spend exactly the coins of the post's payment, or of a payment
  the job holds, and the daemon judges it (`testmempoolaccept`). Valid now, or
  already broadcast or mined, it is kept with that payment (up to four; a
  further one takes the place of the cheapest when it pays more). If the daemon
  does not know the coins it spends yet, such a cancel is kept unchecked (up to
  16 for a payment, two from one client), checked again on every round until
  the daemon knows its coins, and sent with the others when they are due; it is
  dropped only if its signatures then fail. A cancel whose signatures fail, or
  that the daemon will not take as it stands (too low a fee to replace the
  payment, say), is refused, and so is one of coins no payment held spends. The
  answer's `notes` say what was kept and how;
- a cancel is locked at height `D - 2` (`cancel_template`), so Bitcoin takes it from
  nobody, the seller included, while the payment still has time. The Bitcoin daemon
  does not look at it before that height either: until then the service checks its
  signatures and its fee itself, for P2WPKH and P2TR key-spend coins the daemon
  knows, and keeps any other unchecked, as above;
- a cancel is known by its witness id, not its transaction id alone, which does
  not cover the witness. A copy of the buyer's cancel with another witness is
  held as a copy of its own beside the buyer's, never in its place: while
  neither can be checked both are kept and sent, and once the daemon knows the
  coins the bad one is dropped and the buyer's kept. A copy the daemon vouched
  for (accepted, or pools) is never displaced by another;
- a cancel or a signed payment is at most 32 KiB, and a claim is kept without
  the witness parts its signature does not cover (the payment's output index
  and the proof, which completing it writes). A post carries at most eight
  claims, spending at most 16 fee coins between them, and four cancels.

Only the payment's signer can make a payment of its coins or a valid cancel of
it, so nobody crowds out the buyer's; what anyone can make up (a payment id, a
payment of coins the daemon has never seen) is bounded, and the buyer's own
gets in as soon as Bitcoin can check it.

A request names only what a wallet hands over (`terms`, `lock`, `claims`,
`payment`, `payment_hex`, `cancel` or `cancels` as raw transactions). Nothing
the service keeps of its own (the payments held, the unchecked cancels, a
cancel's fee, the client, the job's progress) is read from it.

The answer is `200` with the job's `id` (and `merged` or `held`), `400` for a
request that fails a check, `429` when a limit is reached (the client's live
jobs or the service's, for a job with no payment the daemon vouches for; a
job's unvouched payments or unchecked cancels), `503` when a chain does not
answer (try again). A wallet that gets `429` posts again later, at the latest
once its payment's parent is broadcast. A read returns where a job stands and
never its signed claims, cancels, payments or terms.

On every round the service reads both chains as they are now:

- it completes the claim and submits it once the payment is anchored, and proves
  it again after every reorganization that disconnects it;
- it raises the claim to the top tier as soon as a block made after the claim
  was first seen pooled, by whoever pooled it, leaves it out;
- it sends every claim, payment and cancel with no fee ceiling (`maxfeerate`
  0), and asks the Bitcoin daemon about payments and cancels the same way: each
  carries a fee its signer fixed, which the service cannot lower, so the RPC's
  default ceiling would only refuse what the node takes, such as the top tier of
  any swap worth more than a few dozen reference units;
- it submits the tiers of the first fee asset the node still accepts whose fee
  coin is unspent;
- it completes the claim with a paying transaction in the lock's heights whose
  claim the node accepts (above), so the buyer's fee bump completes it too; a
  paying transaction mined only after `D` ends the job `never`, and so does a
  window whose every payment is passed over once Bitcoin is past `D`;
- it knows each payment it holds by the coins it spends: a confirmed spend of
  them that does not pay is its cancel. Once every payment Bitcoin has shown
  real is spent so, the job is `cancelled` at the latest of those blocks; a
  payment held that later becomes known reopens it. A coin that is merely
  missing from the UTXO set decides nothing;
- it sends a payment it holds vouched for again if a reorganization evicted it
  before `D`;
- it broadcasts every cancel of every payment held that is not settled, the
  checked ones highest fee first and then those not checkable yet, if two
  blocks before `D` no claim proving a payment mined in the lock's heights is
  pooled or mined, whatever its Sequentia node says of the lock, and sends them
  again until a spend of that payment's coins is confirmed. A claim the node
  once accepted withholds nothing once it has left the mempool and the node
  refuses every tier;
- it shows the swap done (`final`) as soon as the claim's block is final.
  An explicit proof requires the claim header to report a standing anchor
  with integer `anchordepth` of at least one, an operational chain and no
  unresolved conflict. The service goes on watching in the background
  (`watching: true`) until the Bitcoin block
  that decided it is `--watch-depth` blocks deep: a Bitcoin reorganization
  before then is followed by proving the claim again. No one waits for that
  depth; it only sets how long the service keeps a finished swap in view.

Its work is bounded. Cancels have a thread of their own, with clients of their
own that give up on a call after 3 seconds. Each pass sends for at most 2
seconds, then spends at most 1 second looking up locks the node has not answered
for, which orders the next pass: no lookup comes before a send. The node's answer
orders the sends and never withholds one: jobs whose lock
it knows go first, then those it has not answered for, then those it says it does
not know. The turns are per payment, known by its coins: every job holding the
same coins shares one turn and one send, so one payment handed over with many
jobs costs one send, and once the daemon takes a cancel of it the rest of its
checked cancels are not sent. Within each, the clients that handed the payments
over take turns, so one client's many payments get one send per turn like any
other's; and each client's cancels never tried go first, nearest deadline first,
then those tried before, the longest ago first, so what one pass does not reach
the next one does. The turns are found by a map, so a pass is linear in its
cancels however many clients hand them over. What the sends tell the jobs is written after the pass's
sends, so writing many jobs never delays another payment's send. A cancel is
sent until 144 blocks past `D`.

The rest of the work follows what happens on the chains, never the number of
jobs or of the clients that posted them. Each Bitcoin block is read from the
daemon once for every job, and kept (two weeks of blocks) as the scripts it pays
and the coins it spends: a job's search for its payment, from `F` to six blocks
past `D` (on to Bitcoin's tip, up to 144 blocks past `D`, while a payment held
with cancels is not settled), passes a block that neither pays its receiving
script nor spends its payments' coins by a lookup, and reads a block whole only
when it does. A block read whole is kept indexed by the scripts it pays and the
coins it spends, so a job it concerns reads only the transactions that touch it:
one block that concerns many jobs costs a lookup for each, not a pass over the
block for each. A proof is built from its payment's block read once for every
claim proving a payment in it (the last eight such blocks are kept, by hash), so
claims on many payments in one block cost one read of it, not one each. The node's fee floors are read once a round for every job.

A job is worked only when something it waits on can have changed, in this
order:

1. something new on the chains concerns it and a claim must be made for it,
   worth at least what the node's floor asks for the lightest proof its payment
   can make (read from the blocks already held, so before it is first tried): a
   Bitcoin block pays its receiving script or spends its payments' coins; a
   Sequentia block anchors a candidate not passed over; its claim is gone from
   the mempool. The tips are told apart by their blocks' hashes, so a block
   rebuilt at the same height counts;
2. its claim is made and something new concerns it: pooled by someone, left out
   of a block (to raise it), or mined;
3. three kinds of work taking turns, one of each in this order: a candidate it
   passed over is due again (the floors read differently from the reading a tier
   was refused at, a block mined after a tier was refused for want of room, or an
   asset became accepted), the claims that clear the ask by the most first; a
   claim to make as in 1 whose claims are all worth less than the floor asks;
   intake changed it since it was last worked. So however many jobs an attacker
   pays under the floor, or floods with intake (new cancels, say), a refused
   claim is tried again in the first background turns of the round after what
   refused it changes;
4. a job whose last round failed, once its backoff is over, fewest failures
   first;
5. the rest, once per Bitcoin block, for the deadline and the state a read
   shows, and a job holding a payment or cancel the daemon cannot check yet,
   whenever a chain moves and at least every ten seconds.

Within each, the jobs take turns by receiving script, least recently worked
first (among the retries of the third, the claims that clear by the most first:
to go ahead of another, a claim must pay more, and then it lands and its job
leaves). The claims of 1 come first; the rest, the upkeep of claims already made
and the claims under the floor included, is background,
and while it runs the service looks at both chains' tips every 200 ms: once
either moves, the round ends and the next one starts at once, so retries, first
tries under the floor and the per-block tick keep a buyer whose payment
was just mined or anchored waiting for one job's work at most. A candidate
refused for its fee rate is never tried again merely because a block arrived, so a job whose claims cannot land (priced under the floor, in assets the
node does not accept) is tried once and then costs a lookup a round, however many
there are and on however many scripts. A buyer whose payment is mined is worked
in the first turns of the round after a Sequentia block anchors it, behind only
the jobs of 1 in that round, each of which cost whoever
made it an output in a new Bitcoin block or a claim the node takes (a claim
pooled pays its fee once mined, and its job leaves); the upkeep of claims already
pooled or mined comes after it.
Measured on regtest with a release build, against 750 to 40,000 attacker jobs,
each on a receiving script of its own, paid by shared transactions and with
claims priced under the floor: once each had been tried, a buyer's claim was
pooled within 2 seconds of a Sequentia block anchoring its payment, the buyer's
cancel went out within a second of `D - 2`, and the service's memory grew by
about 7 KB a job (288 MB at 40,000).
Each job works within a time and block budget, the round within its own; a job
cut short is worked again next round. A job keeps every payment handed over and
the 32 lightest others as candidates, by the proof each makes linking no header (a
later candidate links fewer headers, 80 bytes each, so one dropped can prove lighter
than one kept by that much, a block or two on a live chain). A failing job backs off, up to a minute.

Memory and disk follow the jobs by a bound per job, never by what a payment
weighs: each signed payment is held once, in memory and in one file under
`--data/payments/`, however many jobs it vouches for, and so is each cancel in
memory. So are a payment's coins: they are held once with it, and a job's file
names them only by a digest while the payment's own file holds the transaction,
so a payment of many coins costs each job no more than one of few. Once the daemon vouches for a payment it is held by its transaction id,
whatever the witness of the copies handed over: a mined payment is vouched for
by its id alone, so copies of it with other witnesses cost nothing more: a copy
replaced by the one held, or handed over and then dropped, is let go at once. Until
then each copy is its own, since an unchecked witness may be bad and must never
stand in for another's. A job keeps at most eight claims of 16 KiB each, 64 KiB of payments and
cancels the daemon cannot check yet, and, per payment held, 32 KiB of checked
cancels (only that payment's signer can make one).

Intake caps a request at 512 KiB, a job at eight claims, eight unvouched payments
and, per payment, four cancels (and 16 not yet checkable), a lock at 1,008
Bitcoin blocks from `F` to `D`, the service at `--max-jobs` live jobs and each
client at `--jobs-per-client` live jobs it started (`0` for no limit), never for
a job whose payment the daemon vouches for; a job whose outcome is decided no
longer counts, and a post that merges into a job held starts none.

Jobs are one JSON file each under `--data`, with their payments in
`--data/payments/`, so a restart carries on. A job that
has ended and is buried (the block that decided it, and for a job that did not
complete `D` as well, `--watch-depth` deep) moves to `--data/archive/`, where it
is still answered at `GET /jobs/<id>`, and is removed after 30 days.

## The regtest proof

`tests/regtest/paylock_finality.py` runs the swap on a chain of five committee
members with explicit finality, anchored to a Bitcoin Core regtest daemon, every step
through `paylock`. It needs a node of version 25.3.0 or later, built with its test
framework, and Bitcoin Core at `PARENT_BITCOIND`:

```sh
cargo build -p lwk_paylock
PARENT_BITCOIND=<bitcoind> PAYLOCK_NODE_FUNCTIONAL=<node>/test/functional \
  PAYLOCK_BIN=target/debug/paylock python3 lwk_paylock/tests/regtest/paylock_finality.py \
  --configfile <node>/test/config.ini --tmpdir <empty dir>
```

`PAYLOCK_CASES` picks cases (`path,reorg,refund`); the script's docstring says what each
shows. They can run at the same time with their own `--tmpdir` and `--portseed`.

`tests/regtest/paylock_regtest.py` holds the completion service's attack cases. It is
written over the test network of the node branch `feature/btc-swap-release`, whose
lost-block rule is not part of the released node, and does not run against a released
node.

`tests/regtest/paylock_activation.py` shows that `paylock terms` builds no lock unless
the rule is reported active: against a node with the rule's height far ahead, and stub
reports:

```sh
PAYLOCK_SEQUENTIAD=<node>/src/sequentiad PAYLOCK_BIN=target/debug/paylock \
  python3 lwk_paylock/tests/regtest/paylock_activation.py <empty dir>
```

`cargo test -p lwk_paylock` includes the service's bounds, its intake and its
search by coins, run against fake nodes. The cases that start the `paylock`
binary start `PAYLOCK_TEST_BIN` instead when it is set.
