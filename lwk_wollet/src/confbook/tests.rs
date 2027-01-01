//! Vectors marked Go come from the daemon's `confbook` package. Covenant vectors
//! come from the published templates and the worked example of their document.

use elements::{
    confidential::{AssetBlindingFactor, ValueBlindingFactor},
    hex::FromHex,
    TxOutWitness, Txid,
};

use super::*;

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    Vec::<u8>::from_hex(s).unwrap().try_into().unwrap()
}

/// A 32-byte value whose last byte is `x`, as a scalar or an identifier.
fn n(x: u8) -> [u8; 32] {
    let mut b = [0; 32];
    b[31] = x;
    b
}

/// An asset whose first byte is `x`.
fn a(x: u8) -> [u8; 32] {
    let mut b = [0; 32];
    b[0] = x;
    b
}

fn order() -> [u8; 32] {
    bytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
}

fn point(x: u8) -> Point {
    compress(base(small(x.into())))
}

fn opening(s: u8, r: u8) -> Opening {
    Opening { s: n(s), r: n(r) }
}

fn amount(asset: [u8; 32], value: u64) -> Amount {
    Amount {
        asset,
        value,
        supervised: false,
    }
}

fn nonce(x: u8) -> Nonce {
    Nonce::from_commitment(&point(x)).unwrap()
}

fn script(b: &[u8]) -> Script {
    Script::from(b.to_vec())
}

fn counter(mut k: u8) -> impl FnMut() -> SecretKey {
    move || {
        k += 1;
        small((k - 1).into()).unwrap()
    }
}

// Group and encodings

#[test]
fn reduces_digests() {
    assert_eq!(reduce([0; 32]), None);
    assert_eq!(reduce(order()), None);
    let mut next = order();
    next[31] += 1;
    assert_eq!(scalar_bytes(reduce(next)), n(1));
    next[31] -= 2;
    assert_eq!(scalar_bytes(reduce(next)), next);
    // 2^256 - 1 - n.
    let top = bytes("000000000000000000000000000000014551231950b75fc4402da1732fc9bebe");
    assert_eq!(scalar_bytes(reduce([0xff; 32])), top);
    assert_eq!(scalar(&order()), Err(E::Scalar));
}

#[test]
fn go_generators() {
    for (i, want) in [
        "02806cd8edd6c153e34aa9b9a08755c4be4718b1efb26cb93ffdd99e1b21f2af8e",
        "02d91b15ec47a811f4aa189561d13f5c4d4e81f10dc7dc551f4fea9b84610314c4",
        "0311c00de6f885035e76051430a3c38b2a5f86ab8cf66dae5804ea7307348b19bf",
        "03986b99eb3130e7f0e779f674b85cb51446a676bfb1dfb6034c4bb6397c406210",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(asset_generator(n(i as u8 + 1)), Ok(bytes(want)));
    }
}

fn tx_out(coin: &Coin, o: &Opening, script: Script, nonce: Nonce) -> TxOut {
    let id = asset_id(coin.amount.asset);
    let (asset, value) = if coin.commitment.is_some() {
        let asset =
            Asset::new_confidential(&EC, id, AssetBlindingFactor::from_slice(&o.s).unwrap());
        let value = Value::new_confidential(
            &EC,
            coin.amount.value,
            asset.commitment().unwrap(),
            ValueBlindingFactor::from_slice(&o.r).unwrap(),
        );
        (asset, value)
    } else {
        (Asset::Explicit(id), Value::Explicit(coin.amount.value))
    };
    TxOut {
        asset,
        value,
        nonce,
        script_pubkey: script,
        witness: TxOutWitness::default(),
    }
}

#[test]
fn elements_encodings_match_the_transcript_points() {
    let mut prefixes = BTreeSet::new();
    for i in 0..32 {
        let (amount, o) = (amount(a(i), 1000 + u64::from(i)), opening(i, i + 1));
        let coin = Coin::commit(amount, &o).unwrap();
        let out = tx_out(&coin, &o, Script::new(), Nonce::Null);
        assert_eq!(Coin::from_tx_out(amount, &out), Ok(coin));
        let wire = out.value.commitment().unwrap().serialize();
        prefixes.insert((wire[0], coin.commitment.unwrap().value[0]));
    }
    // The two sign conventions are independent of each other.
    assert_eq!(prefixes.len(), 4);
    // Plus and minus G need the other shift.
    let mut seen = BTreeSet::new();
    for prefix in [10, 11] {
        let mut wire = point(1);
        wire[0] = prefix;
        let generator = Generator::from_slice(&wire).unwrap();
        let p = sec1(generator).unwrap();
        let tweak = Tweak::from_inner(n(3)).unwrap();
        let shifted = PedersenCommitment::new(&EC, 1, tweak, generator).serialize();
        let sum = compress(add(parse(&p).unwrap(), base(small(3))));
        assert_eq!(sum[1..], shifted[1..]);
        seen.insert(p[0]);
    }
    assert_eq!(seen, BTreeSet::from([2, 3]));
}

#[test]
fn half_blinded_and_misstated_outputs() {
    let amount = amount(a(1), 9);
    let coin = Coin::commit(amount, &opening(2, 3)).unwrap();
    let blind = tx_out(&coin, &opening(2, 3), Script::new(), Nonce::Null);
    let plain = tx_out(
        &Coin::explicit(a(1), 9),
        &opening(0, 0),
        Script::new(),
        Nonce::Null,
    );
    assert_eq!(
        Coin::from_tx_out(amount, &plain),
        Ok(Coin::explicit(a(1), 9))
    );
    for out in [
        TxOut {
            value: plain.value,
            ..blind.clone()
        },
        TxOut {
            asset: plain.asset,
            ..blind
        },
        TxOut {
            value: Value::Null,
            ..plain.clone()
        },
    ] {
        assert_eq!(Coin::from_tx_out(amount, &out), Err(E::Point));
    }
    for other in [
        Amount { value: 8, ..amount },
        Amount {
            asset: a(2),
            ..amount
        },
    ] {
        assert_eq!(Coin::from_tx_out(other, &plain), Err(E::Opening));
    }
}

// Burn proofs

fn statement(v: u64, s: u8, r: u8) -> BurnStatement {
    let amount = amount(n(1), v);
    let coin = Coin::commit(amount, &opening(s, r)).unwrap();
    let genesis = std::array::from_fn(|i| i as u8);
    BurnStatement::new(genesis, 0x0102_0304, coin.commitment, amount).unwrap()
}

#[test]
fn go_burn_vector() {
    let b = statement(0x0102_0304_0506_0708, 5, 7);
    let want: [u8; 130] = bytes(concat!(
        "03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb",
        "efbb38b85be53f4e175888d6c59facb90b4845b38de0f9a8b4cd861aa65a966f",
        "03f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8",
        "760e2138921192f0213b5776cb811288697dcf68b13c72452d470d9087597f9d",
    ));
    let proof = b
        .prove_with(&opening(5, 7), |role, _, _| {
            Ok(small([11, 13][role]).unwrap())
        })
        .unwrap();
    assert_eq!(proof.to_bytes(), Ok(want));
    assert_eq!(BurnProof::from_slice(&want), Ok(proof));
    assert_eq!(b.verify(&proof), Ok(()));
}

#[test]
fn go_deterministic_vectors() {
    for (v, s, r, asset, value, proof) in [
        (
            0x0102_0304_0506_0708, 5, 7,
            "03b3bb5c689a50e115760d61dc40305aa7cb479f7bd840dde0582a58be75a122d4",
            "02a1b80b90fd26cbd7c376d930561feda2e4280508af1a7f2c9b11313ac4242a4b",
            "02f6143b2dadc67bb215d3909740e061f4b8bc5b01a7fbb79264224568247eff258e4ead7eb65f78c1bd6ab44e8f845d426f83bcdbd091808ca6b2c41d17c333b1036bb4621ba65cca21696a61b4bb1b7f8dd1103d9fa5e890f7b3e594e1a807aab3902b15e0f39e5b5a6f766cc1c73128d8026f8fccf1a28dc9b34f7b39b1b89039",
        ),
        (
            25, 5, 5,
            "03b3bb5c689a50e115760d61dc40305aa7cb479f7bd840dde0582a58be75a122d4",
            "03058cd2a42fe3b5e34eef57f62e2ecb7bf1efc6c170fe560f71909bafb2bdedf8",
            "02821429f0e09267ee712009634e7c6118ba5fae6c875eb9bf47a2081e5c5591b17221d076464acd207b4b6165ab8eeefe44ee95e900092f73310ada513dd4a7730262768e6970c6e852263354193ee3584259fdf0402f9eb221e982a5427038bb55ff469f788651bfb40c1084e5648df64ca5df3e2581e9b5ecad7d63865d3dc315",
        ),
        (
            100, 0, 7,
            "02806cd8edd6c153e34aa9b9a08755c4be4718b1efb26cb93ffdd99e1b21f2af8e",
            "022982ddf76c17ccebe142a4eb5addf028e41c57b9aaf5dc583ad42a50af20b2dc",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003328576947c9771378969b59f9cded05a44a738abe2b63ccd32a370c089b99c0f4c79e64f71cb0575b9ad0b0f4dba5215f693e7fe25dd4501faa8aa0f19f66436",
        ),
        (
            0, 5, 7,
            "03b3bb5c689a50e115760d61dc40305aa7cb479f7bd840dde0582a58be75a122d4",
            "025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc",
            "020f7d41faac7c555537f703433bcb665fffae3d3e1e8ad1597584ca7727675edda18ee03cf811a8c97a0b3ee1e0d8cc58f74ae054ba8c71a7842eeeca30eccfd9039cd78b2ca610a4e42227fecfcdd5805b5ef534ee21df0e6ac8c8ba376df57c1b51d02c57e1297700c713f5ec97dcaacb009aa7de343db4d72f772dfdbeb14dff",
        ),
        (
            u64::MAX, 5, 0,
            "03b3bb5c689a50e115760d61dc40305aa7cb479f7bd840dde0582a58be75a122d4",
            "02d1fc4c0bb1c66b64f606e1f5850683259b1686b61c006c1dee7a7942c9282bd1",
            "0375ec173de15bbb68696dabf240b4cb1ea2095a1f4e3a67e60cd2699ca588cce2d275d9e020750a8adbd4bd7a5357b4e55d8e5c82f08cd2ba763358af300f5ec00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        let b = statement(v, s, r);
        assert_eq!(b.burn, Commitment { asset: bytes(asset), value: bytes(value) });
        let p = b.prove_deterministic(&opening(s, r)).unwrap();
        assert_eq!(p.to_bytes(), Ok(bytes(proof)));
        assert_eq!(b.verify(&p), Ok(()));
        let replay = BurnStatement { burn_vout: b.burn_vout + 1, ..b };
        let q = replay.prove_deterministic(&opening(s, r)).unwrap();
        assert!(s == 0 || p.asset.r != q.asset.r);
        assert!(r == 0 || p.value.r != q.value.r);
    }
}

#[test]
fn random_proofs_and_identities() {
    for (v, s, r) in [
        (100, 5, 7),
        (0, 5, 7),
        (0, 0, 7),
        (u64::MAX, 0, 7),
        (100, 5, 0),
        (100, 0, 0),
    ] {
        let b = statement(v, s, r);
        let p = b.prove(&opening(s, r)).unwrap();
        let raw = p.to_bytes().unwrap();
        assert_eq!(raw[..65] == [0; 65], s == 0);
        assert_eq!(raw[65..] == [0; 65], r == 0);
        assert_eq!(b.verify(&BurnProof::from_slice(&raw).unwrap()), Ok(()));
        // An identity proof stands for exactly an identity target.
        let swap = |part: SchnorrProof| match part == SchnorrProof::ZERO {
            true => SchnorrProof {
                r: point(3),
                ..part
            },
            false => SchnorrProof::ZERO,
        };
        for bad in [
            BurnProof {
                asset: swap(p.asset),
                ..p
            },
            BurnProof {
                value: swap(p.value),
                ..p
            },
        ] {
            assert_eq!(b.verify(&bad), Err(E::Proof));
        }
    }
}

#[test]
fn burn_binds_its_statement() {
    let b = statement(3, 5, 7);
    let p = b.prove(&opening(5, 7)).unwrap();
    let other = [3; 32];
    for (bad, want) in [
        (BurnStatement { v: 4, ..b }, E::Proof),
        (
            BurnStatement {
                burn_vout: b.burn_vout + 1,
                ..b
            },
            E::Proof,
        ),
        (
            BurnStatement {
                genesis: other,
                ..b
            },
            E::Proof,
        ),
        (BurnStatement { h0: point(3), ..b }, E::Point),
        (
            BurnStatement {
                fee_credit: other,
                ..b
            },
            E::Point,
        ),
        (
            BurnStatement {
                fee_credit: other,
                h0: asset_generator(other).unwrap(),
                ..b
            },
            E::Proof,
        ),
        (
            BurnStatement {
                burn: Commitment {
                    asset: point(9),
                    ..b.burn
                },
                ..b
            },
            E::Proof,
        ),
        (
            BurnStatement {
                burn: Commitment {
                    value: point(9),
                    ..b.burn
                },
                ..b
            },
            E::Proof,
        ),
    ] {
        assert_eq!(bad.verify(&p), Err(want));
    }
    for (o, want) in [
        (opening(4, 7), E::Opening),
        (opening(5, 8), E::Opening),
        (
            Opening {
                s: order(),
                r: n(7),
            },
            E::Scalar,
        ),
        (
            Opening {
                s: n(5),
                r: order(),
            },
            E::Scalar,
        ),
    ] {
        assert_eq!(b.prove(&o), Err(want));
        assert_eq!(b.prove_deterministic(&o), Err(want));
    }
    assert!(!format!("{:?}", opening(5, 7)).contains('5'));
}

#[test]
fn malformed_proofs() {
    let b = statement(9, 2, 3);
    let p = b.prove(&opening(2, 3)).unwrap();
    let raw = p.to_bytes().unwrap();
    for len in [0, 65, 129, 131, 260] {
        let mut bad = raw.to_vec();
        bad.resize(len, 0);
        assert_eq!(BurnProof::from_slice(&bad), Err(E::Proof));
    }
    for i in 0..BURN_PROOF_SIZE {
        let mut bad = raw;
        bad[i] ^= 1;
        assert!(BurnProof::from_slice(&bad)
            .and_then(|q| b.verify(&q))
            .is_err());
    }
    let mut prime: Point =
        bytes("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let mut zero_x = IDENTITY;
    zero_x[0] = 2;
    let mut points = vec![IDENTITY, [4; 33], zero_x, prime];
    prime[0] = 3;
    prime[32] += 1;
    points.push(prime);
    for bad in points {
        for (at, commitment) in [
            (
                0,
                Commitment {
                    asset: bad,
                    ..b.burn
                },
            ),
            (
                65,
                Commitment {
                    value: bad,
                    ..b.burn
                },
            ),
        ] {
            let statement = BurnStatement {
                burn: commitment,
                ..b
            };
            assert_eq!(statement.verify(&p), Err(E::Point));
            let mut proof = raw;
            proof[at..at + 33].copy_from_slice(&bad);
            assert_eq!(BurnProof::from_slice(&proof), Err(E::Point));
        }
    }
    for at in [33, 98] {
        let mut proof = raw;
        proof[at..at + 32].copy_from_slice(&order());
        assert_eq!(BurnProof::from_slice(&proof), Err(E::Scalar));
        proof[at..at + 32].copy_from_slice(&[0; 32]);
        let zero = BurnProof::from_slice(&proof).unwrap();
        assert_eq!(b.verify(&zero), Err(E::Proof));
    }
}

#[test]
fn burn_output_shape() {
    let (credit, o) = (n(1), opening(5, 7));
    let coin = Coin::commit(amount(credit, 90), &o).unwrap();
    let out = tx_out(&coin, &o, script(&[0x6a]), Nonce::Null);
    let read = |v, credit, out: &TxOut| BurnStatement::from_tx_out([7; 32], 2, v, credit, out);
    let b = read(90, credit, &out).unwrap();
    let p = b.prove(&o).unwrap();
    assert_eq!(b.verify(&p), Ok(()));
    // Another value or asset changes the targets, not the shape.
    for (v, asset) in [(91, credit), (90, n(2))] {
        assert_eq!(read(v, asset, &out).unwrap().verify(&p), Err(E::Proof));
    }
    for bad in [
        TxOut {
            nonce: nonce(4),
            ..out.clone()
        },
        TxOut {
            nonce: Nonce::Explicit([0; 32]),
            ..out.clone()
        },
        TxOut {
            script_pubkey: script(&[0x6a, 0]),
            ..out.clone()
        },
        TxOut {
            script_pubkey: script(&[0x51]),
            ..out.clone()
        },
        TxOut {
            script_pubkey: Script::new(),
            ..out.clone()
        },
    ] {
        assert_eq!(read(90, credit, &bad), Err(E::Outputs));
    }
    let plain = Coin::explicit(credit, 90);
    let plain = tx_out(&plain, &o, script(&[0x6a]), Nonce::Null);
    assert_eq!(read(90, credit, &plain), Err(E::Point));
}

// Swaps

fn swap_request() -> (Quote, SwapRequest) {
    let pay = |asset, value, code: &[u8], taker| Payment {
        amount: amount(a(asset), value),
        script: script(code),
        taker,
    };
    let q = Quote {
        genesis: n(99),
        fee_credit: a(3),
        quote_asset: a(1),
        maker: pay(1, 90, &[0x51], false),
        taker: pay(2, 50, &[0x52], true),
    };
    let inputs = [(1, 60), (3, 100), (1, 30), (2, 52)];
    let inputs = (0u8..).zip(inputs).map(|(i, (asset, value))| {
        let amount = amount(a(asset), value);
        // The input of asset 2 is explicit.
        let opening = (asset != 2).then(|| opening(i + 1, i + 11));
        let coin = match &opening {
            Some(o) => Coin::commit(amount, o).unwrap(),
            None => Coin {
                amount,
                commitment: None,
            },
        };
        SwapInput {
            input: Input {
                previous: OutPoint::new(Txid::all_zeros(), i.into()),
                coin,
            },
            taker: asset == 1,
            opening,
        }
    });
    let r = SwapRequest {
        inputs: inputs.collect(),
        outputs: vec![
            q.maker.clone(),
            q.taker.clone(),
            pay(3, 90, &[0x6a], false),
            pay(3, 10, &[0x53], false),
            pay(1, 0, &[0x6a], true),
            pay(2, 2, &[], false),
        ],
        maker_receive: 0,
        taker_receive: 1,
        burn_vout: 2,
        v: 90,
    };
    (q, r)
}

fn accept(
    q: &Quote,
    r: &SwapRequest,
    openings: &[Opening],
) -> (SwapAccept, BTreeMap<u32, Opening>) {
    let outputs: Vec<_> = (0u8..)
        .zip(r.outputs.iter().zip(openings))
        .map(|(i, (p, o))| {
            let fee = p.script.is_empty();
            Output {
                coin: match fee {
                    true => Coin {
                        amount: p.amount,
                        commitment: None,
                    },
                    false => Coin::commit(p.amount, o).unwrap(),
                },
                script: p.script.clone(),
                nonce: if spendable(&p.script) {
                    nonce(i + 1)
                } else {
                    Nonce::Null
                },
            }
        })
        .collect();
    let burn = r.burn_vout as usize;
    let coin = outputs[burn].coin;
    let proof = BurnStatement::new(q.genesis, r.burn_vout, coin.commitment, coin.amount)
        .unwrap()
        .prove_deterministic(&openings[burn])
        .unwrap();
    let accept = SwapAccept {
        version: 2,
        signed_inputs: vec![],
        inputs: r.inputs.iter().map(|i| i.input.previous).collect(),
        outputs,
        proof: proof.to_bytes().unwrap().to_vec(),
    };
    let taker = (0u32..)
        .zip(r.outputs.iter().zip(openings))
        .filter(|(_, (p, _))| p.taker)
        .map(|(i, (_, o))| (i, *o))
        .collect();
    (accept, taker)
}

fn commitments<'a>(coins: impl Iterator<Item = &'a Coin>) -> [u8; 32] {
    let points: Vec<_> = coins
        .flat_map(|c| c.commitment.map_or([IDENTITY; 2], |c| [c.asset, c.value]))
        .collect();
    sha(&[&points.concat()])
}

#[test]
fn go_blind_last_vector() {
    let (q, r) = swap_request();
    let openings = blind_with(&q, &r, counter(21)).unwrap();
    // The taker receipt absorbs the balance, and takes only one sample.
    let residual = bytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0362d08");
    let want = vec![
        opening(21, 22),
        Opening {
            s: n(23),
            r: residual,
        },
        opening(24, 25),
        opening(26, 27),
        opening(28, 29),
        opening(0, 0),
    ];
    assert!(openings == want);
    let (accept, taker) = accept(&q, &r, &openings);
    let coins = r.inputs.iter().map(|i| &i.input.coin);
    assert_eq!(
        commitments(coins.chain(accept.outputs.iter().map(|o| &o.coin))),
        bytes("627af0a5ebc3378b20be2d0834a7b94421a64a8e4a811fee52751abe38e88944")
    );
    let proof: [u8; 130] = bytes("0315c7e29307b09563f3ebbcc46e3289bc3ab1fa02f75da71129328f9f12b744dc3d0c4c81299b71e31db11b083b311ed30b3435bbd1e47f07c800b28d9970ead10284bb449b5dbebdf4509744138d6456907884e599823a913b9d0d722b66c57e5ad8a4115037e16334e0e03ea9b0900eaef1dca66b84e629fd7959e805b87f280e");
    assert_eq!(accept.proof, proof);
    assert_eq!(
        verify_blind_last_swap(&q, &r, &accept, &taker),
        Ok(vec![0, 2])
    );
}

#[test]
fn random_swap_and_hidden_maker_openings() {
    let (q, mut r) = swap_request();
    let openings = blind_last(&q, &r).unwrap();
    let (accept, taker) = accept(&q, &r, &openings);
    // The taker never sees the opening of the maker's credit.
    r.inputs[1].opening = None;
    assert_eq!(
        verify_blind_last_swap(&q, &r, &accept, &taker),
        Ok(vec![0, 2])
    );
    assert_eq!(blind_last(&q, &r), Err(E::Opening));
    let out = tx_out(
        &accept.outputs[0].coin,
        &openings[0],
        script(&[0x51]),
        nonce(1),
    );
    assert_eq!(
        Output::from_tx_out(r.outputs[0].amount, &out),
        Ok(accept.outputs[0].clone())
    );
    r.inputs[1].input.coin.commitment = None;
    assert_eq!(r.check(&q), Err(E::Opening));
    // Explicit taker funds are fine, but not explicit credit.
    let (q, mut r) = swap_request();
    (r.inputs[0].input.coin.commitment, r.inputs[0].opening) = (None, None);
    assert!(blind_last(&q, &r).is_ok());
    r.inputs[0].input.coin.amount.asset = q.fee_credit;
    assert_eq!(blind_last(&q, &r), Err(E::Inputs));
}

#[test]
fn hostile_requests() {
    type Change = fn(&mut Quote, &mut SwapRequest);
    let cases: [(&str, E, Change); 27] = [
        ("maker index", E::Outputs, |_, r| r.maker_receive = 6),
        ("burn index", E::Outputs, |_, r| r.burn_vout = u32::MAX),
        ("zero notional", E::Quote, |_, r| r.v = 0),
        ("notional", E::Quote, |_, r| {
            (r.v, r.outputs[2].amount.value) = (91, 91)
        }),
        ("burn value", E::Quote, |_, r| {
            r.outputs[2].amount.value = 89
        }),
        ("burn payload", E::Quote, |_, r| {
            r.outputs[2].script = script(&[0x6a, 0])
        }),
        ("burn asset", E::Quote, |_, r| {
            r.outputs[2].amount.asset = a(1)
        }),
        ("quote", E::Quote, |q, _| q.maker.amount.value -= 1),
        ("script", E::Quote, |_, r| {
            r.outputs[1].script = script(&[0x51])
        }),
        ("roles", E::Quote, |_, r| r.outputs[1].taker = false),
        ("one asset", E::Quote, |q, r| {
            q.taker.amount.asset = a(1);
            r.outputs[1].amount.asset = a(1);
        }),
        ("taker credit", E::Inputs, |_, r| r.inputs[1].taker = true),
        ("repeated input", E::Inputs, |_, r| {
            r.inputs[2].input.previous = r.inputs[0].input.previous
        }),
        ("empty input", E::Inputs, |_, r| {
            r.inputs[3].input.coin.amount.value = 0
        }),
        ("no taker input", E::Inputs, |_, r| {
            r.inputs.iter_mut().for_each(|i| i.taker = false)
        }),
        ("supervised input", E::Supervised, |_, r| {
            r.inputs[1].input.coin.amount.supervised = true
        }),
        ("supervised output", E::Supervised, |_, r| {
            r.outputs[3].amount.supervised = true
        }),
        ("undisclosed", E::Opening, |_, r| r.inputs[2].opening = None),
        ("false disclosure", E::Opening, |_, r| {
            r.inputs[0].opening = Some(opening(1, 3))
        }),
        ("overspend", E::Balance, |_, r| {
            r.outputs[3].amount.value += 1
        }),
        ("underpay", E::Balance, |_, r| {
            r.outputs[3].amount.value -= 1
        }),
        ("substitution", E::Balance, |_, r| {
            r.outputs[3].amount.asset = a(1)
        }),
        ("carrier of an absent asset", E::Balance, |_, r| {
            r.outputs[4].amount.asset = a(9)
        }),
        ("overflow", E::Balance, |_, r| {
            let mut i = r.inputs[3];
            i.input.coin.amount.value = u64::MAX;
            i.input.previous.vout += 1;
            r.inputs.push(i);
        }),
        ("credit fee", E::Outputs, |q, r| {
            r.outputs[5].amount.asset = q.fee_credit
        }),
        ("second burn", E::Outputs, |_, r| {
            r.outputs[4].amount.value = 1
        }),
        ("credit diversion", E::Outputs, |_, r| {
            r.outputs[3].taker = true
        }),
    ];
    for (name, want, change) in cases {
        let (mut q, mut r) = swap_request();
        change(&mut q, &mut r);
        assert_eq!(blind_last(&q, &r), Err(want), "{name}");
        let (_, good) = swap_request();
        let openings = blind_with(&swap_request().0, &good, counter(21)).unwrap();
        let (accept, taker) = accept(&swap_request().0, &good, &openings);
        assert_eq!(
            verify_blind_last_swap(&q, &r, &accept, &taker),
            Err(want),
            "{name}"
        );
    }
}

#[test]
fn hostile_acceptances() {
    fn commitment(a: &mut SwapAccept, i: usize) -> &mut Commitment {
        a.outputs[i].coin.commitment.as_mut().unwrap()
    }
    type Change = fn(&mut SwapAccept);
    let (q, r) = swap_request();
    let openings = blind_with(&q, &r, counter(21)).unwrap();
    let (good, taker) = accept(&q, &r, &openings);
    let cases: [(&str, E, Change); 21] = [
        ("version", E::Unsigned, |a| a.version = 0),
        ("signed", E::Unsigned, |a| a.signed_inputs = vec![1]),
        ("input count", E::Inputs, |a| a.inputs.truncate(3)),
        ("prevout", E::Inputs, |a| a.inputs[0].vout += 1),
        ("output count", E::Outputs, |a| a.outputs.truncate(5)),
        ("proof length", E::Proof, |a| a.proof.truncate(129)),
        ("trailing proof byte", E::Proof, |a| a.proof.push(0)),
        ("taker script", E::Outputs, |a| {
            a.outputs[1].script = script(&[0x53])
        }),
        ("amount", E::Outputs, |a| {
            a.outputs[1].coin.amount.value += 1
        }),
        ("burn payload", E::Outputs, |a| {
            a.outputs[2].script = script(&[0x6a, 0])
        }),
        ("burn nonce", E::Outputs, |a| a.outputs[2].nonce = nonce(9)),
        ("carrier nonce", E::Outputs, |a| {
            a.outputs[4].nonce = Nonce::Explicit([0; 32])
        }),
        ("receipt nonce", E::Outputs, |a| {
            a.outputs[0].nonce = Nonce::Null
        }),
        ("explicit burn", E::Point, |a| {
            a.outputs[2].coin.commitment = None
        }),
        ("bad point", E::Point, |a| commitment(a, 1).asset = IDENTITY),
        ("blinded fee", E::Outputs, |a| {
            a.outputs[5].coin.commitment = a.outputs[4].coin.commitment
        }),
        ("commitment sum", E::Balance, |a| {
            commitment(a, 1).value = point(6)
        }),
        ("unblinded burn", E::Blinder, |a| {
            let amount = a.outputs[2].coin.amount;
            a.outputs[2].coin = Coin::commit(amount, &opening(0, 25)).unwrap();
        }),
        ("burn asset proof", E::Proof, |a| a.proof[64] ^= 1),
        ("burn value proof", E::Proof, |a| a.proof[129] ^= 1),
        ("no burn proof", E::Proof, |a| a.proof.fill(0)),
    ];
    for (name, want, change) in cases {
        let mut bad = good.clone();
        change(&mut bad);
        assert_eq!(
            verify_blind_last_swap(&q, &r, &bad, &taker),
            Err(want),
            "{name}"
        );
    }
    for bad in [
        BTreeMap::new(),
        BTreeMap::from([(1, openings[1])]),
        BTreeMap::from([(1, openings[2]), (4, openings[4])]),
        BTreeMap::from([
            (
                1,
                Opening {
                    s: order(),
                    ..openings[1]
                },
            ),
            (4, openings[4]),
        ]),
    ] {
        assert_eq!(verify_blind_last_swap(&q, &r, &good, &bad), Err(E::Opening));
    }
    // A proof made for the same burn on another chain or output.
    for statement in [(n(98), 2), (q.genesis, 3)] {
        let burn = good.outputs[2].coin;
        let other = BurnStatement::new(statement.0, statement.1, burn.commitment, burn.amount);
        let proof = other.unwrap().prove(&openings[2]).unwrap();
        let bad = SwapAccept {
            proof: proof.to_bytes().unwrap().to_vec(),
            ..good.clone()
        };
        assert_eq!(verify_blind_last_swap(&q, &r, &bad, &taker), Err(E::Proof));
    }
}

#[test]
fn hidden_credit_shortfall_is_refused() {
    // The maker burns one atom less, and keeps the other in its change. All the
    // commitments still balance, and only the burn proof can tell.
    let (q, r) = swap_request();
    let mut openings = blind_with(&q, &r, counter(21)).unwrap();
    let mut balance = None;
    for (i, out) in r.outputs.iter().enumerate() {
        let value = out.amount.value - u64::from(i == 2) + u64::from(i == 3);
        let before = openings[i].contribution(out.amount.value).unwrap();
        let after = openings[i].contribution(value).unwrap();
        balance = sum(balance, sum(before, after.map(|k| k.negate())));
    }
    openings[3].r = scalar_bytes(sum(scalar(&openings[3].r).unwrap(), balance));
    let (mut bad, taker) = accept(&q, &r, &openings);
    for (i, value) in [(2, 89), (3, 11)] {
        let coin = Coin::commit(amount(a(3), value), &openings[i]).unwrap();
        bad.outputs[i].coin.commitment = coin.commitment;
    }
    assert_eq!(verify_blind_last_swap(&q, &r, &bad, &taker), Err(E::Proof));
}

#[test]
fn outputs_reusing_an_input_generator() {
    // The commitments balance and the openings are right, but no surjection proof
    // exists against an input with the same generator.
    let (q, r) = swap_request();
    let honest = blind_with(&q, &r, counter(21)).unwrap();
    for (i, s, ok) in [
        // The taker receipt against the explicit input of its asset.
        (1, 0, false),
        // The others against the blinded inputs of their assets.
        (0, 1, false),
        (0, 3, false),
        (2, 2, false),
        (3, 2, false),
        (4, 1, false),
        (4, 3, false),
        (0, 40, true),
        (1, 40, true),
        (2, 40, true),
        (3, 40, true),
        (4, 40, true),
    ] {
        let value = r.outputs[i].amount.value;
        let total = honest[i].contribution(value).unwrap();
        let used = opening(s, 0).contribution(value).unwrap();
        let mut openings = honest.clone();
        openings[i] = Opening {
            s: n(s),
            r: scalar_bytes(sum(total, used.map(|k| k.negate()))),
        };
        let (accept, taker) = accept(&q, &r, &openings);
        let want = if ok { Ok(vec![0, 2]) } else { Err(E::Blinder) };
        assert_eq!(
            verify_blind_last_swap(&q, &r, &accept, &taker),
            want,
            "output {i} with blinder {s}"
        );
    }
}

#[test]
fn maker_blinders() {
    let maker = Coin::commit(amount(a(1), 42), &opening(11, 12)).unwrap();
    for (s, r, ok) in [
        (11, 13, false),
        (14, 12, false),
        (12, 14, false),
        (14, 14, false),
        (0, 14, false),
        (13, 0, false),
        (13, 14, true),
    ] {
        let burn = Coin::commit(amount(a(2), 17), &opening(s, r)).unwrap();
        let want = if ok { Ok(()) } else { Err(E::Blinder) };
        assert_eq!(independent([&maker, &burn]), want);
    }
    assert_eq!(Coin::commit(amount(a(0), 0), &opening(0, 0)), Err(E::Point));
}

// Confidential locks

/// Signatures of the Go fixture, over digests whose last byte counts from one.
const SIGNATURES: [&str; 6] = [
    "866877584044fc89a8d96e7a74f011b5419bd3ff58f757618fa07f3b7aa49a76922ca56f1292cc9fd60490a3770ac4e6efb03441d8e32baaf924dc10985e191f",
    "ad0fdcfbff9e2eb6c8e2289503acd84ae224c1513844847b4b7cabffa4d9c16993b12f64932f448b8374c280faa5f7e7b1eaafaac4e49fdd0f24deca5f63a098",
    "1cb04566b6ff617f11594619d5282ac50e969cbb1560fbda2c92cab286f65ab3321236f00d77ae08cd947784aabf350d6b1a73be61133e5c46a0fc3a55525145",
    "eeb63afc8541448de5999520d6edba9a1b648bc5004f879c27d2a968349b431652e5287e47c44f2e81b0cda8e076dfb68c7684a4b67f470b4799f6321f0f3fc9",
    "1881c547624b892f62a17e41667041a1120d64617839c44d05b0b692eac7c26ceef71e21f31d2cc6929ede00ae3d275a5fc1a91d3df981f103d5747b82df243b",
    "6af20ae4c99ee510650cb8b026eaa719493df560543c70ec2ec5fbcacdeda5e923a372bdee36d5445203024f26ca3ea48b8261a7bf6ef50f2443caaee07dfdf0",
];

fn paylock() -> ConfidentialPayLockTerms {
    let lock = Coin::commit(amount(a(3), 20), &opening(5, 9)).unwrap();
    let txid = |x| Txid::from_byte_array(n(x));
    let (buyer_spk, maker_spk) = (script(&[0x51]), script(&[0x52]));
    let credit = Coin::explicit(a(4), 500);
    let (receipt_opening, carrier_opening) = (opening(2, 4), opening(8, 65));
    let receipt = Coin::commit(lock.amount, &receipt_opening).unwrap();
    let carrier = Coin::commit(amount(a(3), 0), &carrier_opening).unwrap();
    let ladder = |leaf: PayLockLeaf| -> Vec<LadderEntry> {
        let claim = leaf == PayLockLeaf::Claim;
        let (recipient, escrow) = match claim {
            true => (buyer_spk.clone(), script(&[0x6a])),
            false => (maker_spk.clone(), maker_spk.clone()),
        };
        let entry = |(j, fee)| {
            let index = 2 * leaf as usize + j;
            let plain = |coin, script, nonce| Output {
                coin,
                script,
                nonce,
            };
            let mut outputs = vec![
                plain(receipt, recipient.clone(), nonce(12)),
                plain(credit, escrow.clone(), Nonce::Null),
                plain(carrier, script(&[0x6a]), Nonce::Null),
            ];
            if fee < 40 {
                let change = Coin::explicit(a(5), 40 - fee);
                outputs.push(plain(change, script(&[0x53]), Nonce::Null));
            }
            outputs.push(plain(Coin::explicit(a(5), fee), Script::new(), Nonce::Null));
            let input = |id, vout, coin| Input {
                previous: OutPoint::new(txid(id), vout),
                coin,
            };
            LadderEntry {
                leaf,
                inputs: vec![
                    input(7, 0, lock),
                    input(7, 1, credit),
                    input(8, 3, Coin::explicit(a(5), 40)),
                ],
                outputs,
                vsize: 200,
                sighash: 0,
                digest: n(index as u8 + 1),
                signature: Vec::from_hex(SIGNATURES[index]).unwrap(),
                receipt_opening,
                carrier_opening,
            }
        };
        [20, 40].into_iter().enumerate().map(entry).collect()
    };
    ConfidentialPayLockTerms {
        fee_mode: FeeMode::PrepaidCredit,
        lock_txid: txid(7),
        lock,
        lock_opening: opening(5, 9),
        btc_fee_credit: a(4),
        p_sat: 500,
        buyer_key: bytes("daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee8729"),
        seller_key: bytes("7a9375ad6167ad54aa74c6348cc54d344cc5dc9487d847049d5eabb0fa03c8fb"),
        claim: ladder(PayLockLeaf::Claim),
        refund: ladder(PayLockLeaf::Refund),
        emergency_refund: ladder(PayLockLeaf::EmergencyRefund),
        buyer_spk: buyer_spk.clone(),
        maker_refund_spk: maker_spk.clone(),
    }
}

#[test]
fn go_confidential_paylock_vector() {
    let p = paylock();
    let out = &p.claim[0].outputs;
    assert_eq!(
        commitments([&p.lock, &out[0].coin, &out[2].coin].into_iter()),
        bytes("68c9083914b3737d2d0d47ed4cf5b6a84770886638f08be6dc741e16ee1e733f")
    );
    assert_eq!(p.verify(), Ok(()));
}

#[test]
fn hostile_confidential_terms() {
    type Change = fn(&mut ConfidentialPayLockTerms);
    let cases: [(&str, E, Change); 22] = [
        ("drip", E::Terms, |p| p.fee_mode = FeeMode::SeqDrip),
        ("zero price", E::Terms, |p| p.p_sat = 0),
        ("empty lock", E::Terms, |p| p.lock.amount.value = 0),
        ("supervised", E::Terms, |p| p.lock.amount.supervised = true),
        ("explicit lock", E::Terms, |p| p.lock.commitment = None),
        ("credit as the asset", E::Terms, |p| p.btc_fee_credit = a(3)),
        ("buyer script", E::Terms, |p| p.buyer_spk = Script::new()),
        ("seller script", E::Terms, |p| {
            p.maker_refund_spk = script(&[0x6a])
        }),
        ("lock opening", E::Opening, |p| {
            p.lock_opening = opening(5, 10)
        }),
        ("bad key", E::Terms, |p| p.seller_key = [0; 32]),
        ("wrong signer", E::Signature, |p| p.buyer_key = p.seller_key),
        ("missing claim", E::Ladder, |p| p.claim.clear()),
        ("missing refund", E::Ladder, |p| p.refund.clear()),
        ("missing emergency", E::Ladder, |p| {
            p.emergency_refund.clear()
        }),
        ("substituted leaf", E::Ladder, |p| {
            p.emergency_refund = p.refund.clone()
        }),
        ("refund burn", E::Credit, |p| {
            p.refund[1].outputs[1].script = script(&[0x6a])
        }),
        ("claim refund", E::Credit, |p| {
            p.claim[0].outputs[1].script = script(&[0x52])
        }),
        ("equal rate", E::FeeOrder, |p| p.claim[1].vsize = 400),
        ("decreasing rate", E::FeeOrder, |p| p.refund[1].vsize = 401),
        ("same fee", E::FeeOrder, |p| {
            p.claim[1].outputs = p.claim[0].outputs.clone();
            p.claim[1].vsize = 100;
        }),
        ("lower fee", E::FeeOrder, |p| p.refund.swap(0, 1)),
        ("other fee asset", E::FeeOrder, |p| {
            p.claim[1].inputs[2].coin.amount.asset = a(6);
            p.claim[1].outputs[3].coin.amount.asset = a(6);
        }),
    ];
    for (name, want, change) in cases {
        let mut p = paylock();
        change(&mut p);
        assert_eq!(p.verify(), Err(want), "{name}");
    }
}

#[test]
fn hostile_ladder_entries() {
    type Change = fn(&mut LadderEntry);
    let cases: [(&str, E, Change); 43] = [
        ("sighash", E::Signature, |e| e.sighash = 0x83),
        ("no signature", E::Signature, |e| e.signature.clear()),
        ("sighash byte", E::Signature, |e| e.signature.push(1)),
        ("digest", E::Signature, |e| e.digest[0] = 1),
        ("lock txid", E::Inputs, |e| {
            e.inputs[0].previous.txid = Txid::all_zeros()
        }),
        ("lock coin", E::Inputs, |e| {
            e.inputs[0].coin.amount.value = 21
        }),
        ("escrow txid", E::Inputs, |e| {
            e.inputs[1].previous.txid = Txid::all_zeros()
        }),
        ("escrow index", E::Inputs, |e| e.inputs[1].previous.vout = 2),
        ("escrow value", E::Inputs, |e| {
            e.inputs[1].coin.amount.value = 499
        }),
        ("swapped", E::Inputs, |e| e.inputs.swap(0, 1)),
        ("blinded escrow", E::Inputs, |e| {
            e.inputs[1].coin.commitment = e.inputs[0].coin.commitment
        }),
        ("no funding", E::Inputs, |e| e.inputs.truncate(2)),
        ("extra input", E::Inputs, |e| e.inputs.push(e.inputs[2])),
        ("repeated input", E::Inputs, |e| {
            e.inputs[2].previous = e.inputs[1].previous
        }),
        ("few outputs", E::Outputs, |e| e.outputs.truncate(3)),
        ("many outputs", E::Outputs, |e| {
            e.outputs.push(e.outputs[4].clone())
        }),
        ("same generator", E::Reblind, |e| {
            let lock = e.inputs[0].coin.commitment.unwrap();
            e.outputs[0].coin.commitment.as_mut().unwrap().asset = lock.asset
        }),
        ("explicit receipt", E::Reblind, |e| {
            e.outputs[0].coin.commitment = None
        }),
        ("receipt script", E::Reblind, |e| {
            e.outputs[0].script = script(&[0x53])
        }),
        ("receipt amount", E::Reblind, |e| {
            e.outputs[0].coin.amount.value += 1
        }),
        ("receipt nonce", E::Reblind, |e| {
            e.outputs[0].nonce = Nonce::Null
        }),
        ("credit amount", E::Credit, |e| {
            e.outputs[1].coin.amount.value += 1
        }),
        ("credit asset", E::Credit, |e| {
            e.outputs[1].coin.amount.asset = a(3)
        }),
        ("credit nonce", E::Credit, |e| e.outputs[1].nonce = nonce(3)),
        ("blinded credit", E::Credit, |e| {
            e.outputs[1].coin.commitment = e.outputs[0].coin.commitment
        }),
        ("carrier amount", E::Carrier, |e| {
            e.outputs[2].coin.amount.value = 1
        }),
        ("carrier nonce", E::Carrier, |e| {
            e.outputs[2].nonce = nonce(3)
        }),
        ("carrier payload", E::Carrier, |e| {
            e.outputs[2].script = script(&[0x6a, 0])
        }),
        ("explicit carrier", E::Carrier, |e| {
            e.outputs[2].coin.commitment = None
        }),
        ("carrier of an absent asset", E::Carrier, |e| {
            e.outputs[2].coin = Coin::commit(amount(a(9), 0), &e.carrier_opening).unwrap()
        }),
        ("carrier generator", E::Carrier, |e| {
            e.carrier_opening = opening(5, 65);
            e.outputs[2].coin = Coin::commit(e.outputs[2].coin.amount, &e.carrier_opening).unwrap()
        }),
        ("receipt opening", E::Opening, |e| {
            e.receipt_opening = opening(2, 7)
        }),
        ("carrier opening", E::Opening, |e| {
            e.carrier_opening = opening(7, 65)
        }),
        ("unbalanced", E::Balance, |e| {
            e.carrier_opening = opening(8, 2);
            e.outputs[2].coin = Coin::commit(e.outputs[2].coin.amount, &e.carrier_opening).unwrap()
        }),
        ("blinded funding", E::Fee, |e| {
            e.inputs[2].coin.commitment = e.inputs[0].coin.commitment
        }),
        ("supervised funding", E::Fee, |e| {
            e.inputs[2].coin.amount.supervised = true
        }),
        ("zero vsize", E::Fee, |e| e.vsize = 0),
        ("fee asset", E::Fee, |e| {
            e.outputs[4].coin.amount.asset = a(6)
        }),
        ("fee above funding", E::Fee, |e| {
            e.outputs[4].coin.amount.value = 41
        }),
        ("missing fee", E::Fee, |e| e.outputs.truncate(4)),
        ("change amount", E::Fee, |e| {
            e.outputs[3].coin.amount.value += 1
        }),
        ("burned change", E::Fee, |e| {
            e.outputs[3].script = script(&[0x6a])
        }),
        ("missing change", E::Fee, |e| drop(e.outputs.remove(3))),
    ];
    for (name, want, change) in cases {
        let mut p = paylock();
        change(&mut p.claim[0]);
        assert_eq!(p.verify(), Err(want), "{name}");
    }
    // The carrier may use the asset of any input.
    for asset in [a(3), a(4), a(5)] {
        let mut p = paylock();
        let e = &mut p.claim[0];
        e.outputs[2].coin = Coin::commit(amount(asset, 0), &e.carrier_opening).unwrap();
        assert_eq!(p.verify(), Ok(()));
    }
}

#[test]
fn ladder_outputs_reusing_an_input_generator() {
    // The lock is blinded by 5, and the credit and funding inputs are explicit.
    // The receipt and carrier always add up to the lock: 20*5 + 9 = 109.
    let (credit, other, same) = (a(4), a(5), a(3));
    for (funding, carrier, receipt_opening, carrier_opening, want) in [
        (
            other,
            credit,
            opening(2, 4),
            opening(0, 65),
            Err(E::Carrier),
        ),
        (other, other, opening(2, 4), opening(0, 65), Err(E::Carrier)),
        (same, same, opening(2, 4), opening(0, 65), Err(E::Carrier)),
        (same, same, opening(0, 44), opening(8, 65), Err(E::Reblind)),
        (other, credit, opening(2, 4), opening(8, 65), Ok(())),
        (other, other, opening(2, 4), opening(8, 65), Ok(())),
        (same, same, opening(2, 4), opening(8, 65), Ok(())),
    ] {
        let mut p = paylock();
        for e in &mut p.claim {
            e.inputs[2].coin.amount.asset = funding;
            for out in &mut e.outputs[3..] {
                out.coin.amount.asset = funding;
            }
            e.outputs[0].coin = Coin::commit(p.lock.amount, &receipt_opening).unwrap();
            e.outputs[2].coin = Coin::commit(amount(carrier, 0), &carrier_opening).unwrap();
            (e.receipt_opening, e.carrier_opening) = (receipt_opening, carrier_opening);
        }
        assert_eq!(p.verify(), want, "funding {funding:?} carrier {carrier:?}");
    }
}

#[test]
fn false_split_between_receipt_and_carrier() {
    // 1*2 + 4 + 19*3 + 46 = 20*5 + 9, so the commitments balance while the
    // receipt holds one atom and the burned carrier the rest.
    let mut p = paylock();
    let e = &mut p.claim[0];
    e.carrier_opening = opening(3, 46);
    for (i, value, o) in [(0, 1, e.receipt_opening), (2, 19, e.carrier_opening)] {
        let coin = Coin::commit(amount(a(3), value), &o).unwrap();
        e.outputs[i].coin.commitment = coin.commitment;
    }
    assert_eq!(p.verify(), Err(E::Opening));
}

// Passive orders

/// The prepaid order of 100,000 atoms in the covenant's document.
const ORDER_DATA: &str = "c2b9e1b8e86b42590ed47200cdd915aac4df5c348ae7db7b1be694ea686081b30000000000000007000000000000000300000000000003e8f21dea74d898cfeaf836ecc99ad0331bade09711ff927365e91ada2ff4cb5caf00000000000000321eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c0207c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b6907c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b690000000005b546842bf2a2465d5aefc814c7ae2989e1f3810bd6305f92d45dd558e6d026b4f3eb8cb0aad55c1a62d4b262e1ee0322caa38aa08ee8e37ae7e960d5414dad1a000cd14063479ad69a090b258277ec8fba6f99419a2ffb248981510657c944ccd1148e9700000000000186a0ffe0d54657f1553f80cf90d55a85a79aa7798b04e8d84904b4255d6d847070de";
const VAULT_DATA: &str = "07c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b691eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2ce7e43ea372a3083814ffb47bbf8b6a14ea1ae61a00deaf57c326bf8af65d17721abd6fa350968a4ec7e85396433072f167611df5af5385047457cd1a435ac70b";

fn prepaid() -> PayLockCovenantTerms {
    PayLockCovenantTerms::decode(&Vec::from_hex(ORDER_DATA).unwrap()).unwrap()
}

fn drip() -> PayLockCovenantTerms {
    PayLockCovenantTerms {
        fee_mode: FeeMode::SeqDrip,
        min_lot: 2_000,
        pair_salt: [0; 32],
        credit_cov_hash: [0; 32],
        ..prepaid()
    }
}

/// Recompute the vault's hash after a change of terms.
fn rebound(terms: PayLockCovenantTerms) -> PayLockCovenantTerms {
    terms
        .resting(terms.pair_salt, terms.expected_n_total)
        .unwrap()
}

fn policy() -> PayLockPolicy {
    let t = prepaid();
    PayLockPolicy {
        btc_fee_credit: t.credit_asset,
        fee_script_hash: t.fee_script_hash,
        b_min: 5,
        btc_genesis_height: 840_000,
    }
}

fn covenant_out(asset: [u8; 32], value: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset_id(asset)),
        value: Value::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn order_coin(t: &PayLockCovenantTerms) -> CovenantCoin {
    CovenantCoin {
        cmr: PAYLOCK_COVENANT_CMR,
        tap_data: t.encode(),
        out: covenant_out(t.asset_a, t.expected_n_total, t.script_pubkey().unwrap()),
    }
}

fn vault_coin(t: &PayLockCovenantTerms, credits: u64) -> CovenantCoin {
    CovenantCoin {
        cmr: PAYLOCK_CREDIT_VAULT_CMR,
        tap_data: t.vault().encode(),
        out: covenant_out(t.credit_asset, credits, t.vault().script_pubkey().unwrap()),
    }
}

fn verify(t: &PayLockCovenantTerms) -> Result<PayLockOrder> {
    let vault = (t.fee_mode == FeeMode::PrepaidCredit).then(|| vault_coin(t, 250_000));
    PayLockOrder::verify(&policy(), &order_coin(t), vault.as_ref())
}

fn reservation(t: &PayLockCovenantTerms, fill: u64) -> PayLockReservation {
    use crate::bitcoin::Txid as BtcTxid;
    PayLockReservation {
        u_btc: bitcoin::OutPoint::new(BtcTxid::from_byte_array(sha(&[b"btc funding"])), 3),
        order_outpoint: OutPoint::new(Txid::from_byte_array(sha(&[b"order funding"])), 0x0102_0304),
        fill,
        p_sat: t.price(fill).try_into().unwrap_or(u64::MAX),
        f_res: 900_000,
    }
}

fn key_script(key: &str) -> Script {
    script(&Vec::from_hex(&format!("5120{key}")).unwrap())
}

#[test]
fn covenant_address_vectors() {
    let t = prepaid();
    assert_eq!(t.encode(), Vec::<u8>::from_hex(ORDER_DATA).unwrap());
    assert_eq!(t.vault().encode(), Vec::<u8>::from_hex(VAULT_DATA).unwrap());
    assert_eq!(
        PayLockCreditVault::decode(&t.vault().encode()),
        Ok(t.vault())
    );
    let with = |t: PayLockCovenantTerms, total| {
        rebound(PayLockCovenantTerms {
            expected_n_total: total,
            ..t
        })
    };
    let free = PayLockCovenantTerms { b_min: 0, ..drip() };
    for (t, key) in [
        (
            t,
            "48b90a64d7b687195006bea7384da926cf2e5ca985e5cfae2800a1b5ae7c1b9d",
        ),
        (
            with(t, 100_001),
            "c607abbacbb1a6ea93f300bc80a493c9d80633eb9537e2abf1bc2a25fa412e0f",
        ),
        (
            with(t, 100_002),
            "a3ebf78db4a756589e7d41728d0937976304e7b5ac47ae996ff751a3ef12f074",
        ),
        (
            drip(),
            "a34cef1b741e904eaf616434beed03a00606a6392709ee17fcccb716388adb82",
        ),
        (
            with(free, 100_005),
            "34e209fe5e2896ca7fd3b7cae20db4c7a720dd77236b6c9a2d7e7f07cff6f61c",
        ),
    ] {
        assert_eq!(t.script_pubkey(), Ok(key_script(key)));
        assert_eq!(t.validate(), Ok(()));
    }
    for (total, key) in [
        (
            100_000,
            "734aafdc4444cfc7b8844d8d4d71b99977f244135a0432a0b36465baa2a75d31",
        ),
        (
            100_002,
            "4555c8dc2ec22b94279420240686d016f465e37b1dac06e1c338f0cbb682f531",
        ),
        (
            100_003,
            "c72eece89e240bcbaaefbd3ce8fbb90f25134dad0ffe93a85f9897055412b8b4",
        ),
        (
            100_004,
            "26e488e16d3dc3b55a69820712ca327f3bd306e0e47f31193a01f863727c6cc5",
        ),
    ] {
        assert_eq!(with(t, total).vault().script_pubkey(), Ok(key_script(key)));
    }
    let leaf = (
        Script::from(PAYLOCK_COVENANT_CMR.to_vec()),
        LeafVersion::from_u8(SIMPLICITY_LEAF).unwrap(),
    );
    let block = with(t, 100_001).spend_info().unwrap().control_block(&leaf);
    assert_eq!(
        block.unwrap().serialize(),
        Vec::<u8>::from_hex("bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0e05f27d6c4da9a5a3e4d1b83e98f688ddc83ae181f230a88cb6c4751ae22e0f8").unwrap()
    );
}

#[test]
fn reservation_vector() {
    let t = prepaid();
    let order = verify(&t).unwrap();
    assert_eq!((*order.terms(), order.credits()), (t, 250_000));
    let lock = order.reserve(&reservation(&t, 40_000)).unwrap();
    assert_eq!(t.price(40_000), 93_334);
    assert_eq!(
        lock.lock_id,
        bytes("1787323108959d75c770e9a86ee3b82b79f1b97934f4639f6be5fb8c7c1d6995")
    );
    assert_eq!(
        lock.p_seller_lock,
        bytes("02b5c78d140e56f72872710bf62707a088b346a185c1e37dd5902be75a7db526a9")
    );
    assert_eq!(
        lock.w_seller_lock,
        bytes("869e0e64e56911c513b6f1af0a39310f9a36808356b26142c6e463489489110a")
    );
    assert_eq!(
        (lock.locked, lock.drip, lock.credits_left),
        (40_000, 0, 156_666)
    );
    assert_eq!(
        (lock.f_res, lock.deadline, lock.r_long),
        (900_000, 900_012, 900_300)
    );
    let rest = lock.remainder.unwrap();
    for (script, key) in [
        (
            rest.script_pubkey(),
            "7c35c87ddc18964dbc519f36d8a40c2b0edead273226727ea537d8c3caf27816",
        ),
        (
            rest.vault().script_pubkey(),
            "9cce66db9cbca4d4103f9916ef8a90880755c40184f0d1dd60ab49d52ee3f459",
        ),
        (
            lock.refund.script_pubkey(),
            "18b96f97a2ef7e55ac715bdf10391df93ec2820e23e05c73ecef2ed82978282b",
        ),
        (
            lock.refund.vault().script_pubkey(),
            "f17189d5ef49ce0fafed55eaac0d1a4dc6a30de321d215739644411c84772275",
        ),
    ] {
        assert_eq!(script, Ok(key_script(key)));
    }
    assert_eq!((rest.validate(), lock.refund.validate()), (Ok(()), Ok(())));
    // Another order coin or Bitcoin coin is another lock.
    let mut r = reservation(&t, 40_000);
    r.order_outpoint.vout += 1;
    let other = order.reserve(&r).unwrap();
    assert_ne!(other.lock_id, lock.lock_id);
    assert_ne!(other.w_seller_lock, lock.w_seller_lock);
    r = reservation(&t, 40_000);
    r.u_btc.vout += 1;
    assert_ne!(order.reserve(&r).unwrap().lock_id, lock.lock_id);
}

#[test]
fn malformed_covenant_data() {
    let data = prepaid().encode();
    let vault = prepaid().vault().encode();
    assert_eq!((data.len(), vault.len()), (338, 128));
    for bad in [&data[..337], &[&data[..], &[0]].concat(), &[]] {
        assert_eq!(PayLockCovenantTerms::decode(bad), Err(E::TapData));
    }
    for bad in [&vault[..127], &[&vault[..], &[0]].concat(), &[]] {
        assert_eq!(PayLockCreditVault::decode(bad), Err(E::TapData));
    }
    for mode in [2, 0x80, 0xff] {
        let mut bad = data.clone();
        bad[193] = mode;
        assert_eq!(PayLockCovenantTerms::decode(&bad), Err(E::TapData));
    }
}

#[test]
fn substituted_programs_data_and_coins() {
    type Change = fn(&mut CovenantCoin);
    let t = prepaid();
    let blind = |c: &mut CovenantCoin| {
        let coin = Coin::commit(amount(a(1), 1), &opening(2, 3)).unwrap();
        c.out.value = tx_out(&coin, &opening(2, 3), Script::new(), Nonce::Null).value;
    };
    let order_cases: [(&str, E, Change); 9] = [
        ("wrong program", E::Cmr, |c| c.cmr[0] ^= 1),
        ("the vault's program", E::Cmr, |c| {
            c.cmr = PAYLOCK_CREDIT_VAULT_CMR
        }),
        ("short data", E::TapData, |c| c.tap_data.truncate(300)),
        ("price in the data", E::Script, |c| c.tap_data[39] = 8),
        ("bond in the data", E::Script, |c| c.tap_data[95] = 51),
        ("script", E::Script, |c| {
            c.out.script_pubkey = script(&[0x51])
        }),
        ("amount", E::Holding, |c| {
            c.out.value = Value::Explicit(99_999)
        }),
        ("asset", E::Holding, |c| {
            c.out.asset = Asset::Explicit(asset_id(a(1)))
        }),
        ("blinded", E::Holding, blind),
    ];
    let vault = vault_coin(&t, 250_000);
    for (name, want, change) in order_cases {
        let mut bad = order_coin(&t);
        change(&mut bad);
        assert_eq!(
            PayLockOrder::verify(&policy(), &bad, Some(&vault)),
            Err(want),
            "{name}"
        );
    }
    let vault_cases: [(&str, E, Change); 9] = [
        ("wrong program", E::Cmr, |c| c.cmr = PAYLOCK_COVENANT_CMR),
        ("wrong covenant", E::Cmr, |c| c.tap_data[127] ^= 1),
        ("wrong order", E::TapData, |c| c.tap_data[64] ^= 1),
        ("wrong maker", E::TapData, |c| c.tap_data[0] ^= 1),
        ("long data", E::TapData, |c| c.tap_data.push(0)),
        ("script", E::Script, |c| {
            c.out.script_pubkey = script(&[0x51])
        }),
        ("asset", E::Holding, |c| {
            c.out.asset = Asset::Explicit(asset_id(a(1)))
        }),
        ("blinded", E::Holding, blind),
        // 100,000 atoms cost 233,334 satoshis.
        ("short credit", E::Credit, |c| {
            c.out.value = Value::Explicit(233_333)
        }),
    ];
    for (name, want, change) in vault_cases {
        let mut bad = vault.clone();
        change(&mut bad);
        assert_eq!(
            PayLockOrder::verify(&policy(), &order_coin(&t), Some(&bad)),
            Err(want),
            "{name}"
        );
    }
    assert!(
        PayLockOrder::verify(&policy(), &order_coin(&t), Some(&vault_coin(&t, 233_334))).is_ok()
    );
    assert_eq!(
        PayLockOrder::verify(&policy(), &order_coin(&t), None),
        Err(E::Credit)
    );
    let d = drip();
    assert_eq!(
        PayLockOrder::verify(&policy(), &order_coin(&d), Some(&vault)),
        Err(E::Credit)
    );
}

#[test]
fn local_policy() {
    let (p, d) = (prepaid(), drip());
    let other = |change: fn(&mut PayLockPolicy), t: &PayLockCovenantTerms| {
        let mut policy = policy();
        change(&mut policy);
        let vault = (t.fee_mode == FeeMode::PrepaidCredit).then(|| vault_coin(t, 250_000));
        PayLockOrder::verify(&policy, &order_coin(t), vault.as_ref()).err()
    };
    for (change, prepaid, drip) in [
        (
            (|p| p.btc_genesis_height += 1) as fn(&mut PayLockPolicy),
            true,
            true,
        ),
        (|p| p.btc_fee_credit[0] ^= 1, true, false),
        (|p| p.fee_script_hash[0] ^= 1, false, true),
        (|p| p.b_min = 6, false, true),
    ] {
        assert_eq!(matches!(other(change, &p), Some(E::Policy(_))), prepaid);
        assert_eq!(matches!(other(change, &d), Some(E::Policy(_))), drip);
    }
}

#[test]
fn inverted_and_impossible_terms() {
    type Change = fn(&mut PayLockCovenantTerms);
    let cases: [(&str, Change); 15] = [
        ("another seller", |t| t.p_seller_x = [2; 32]),
        ("no parity", |t| t.p_seller_parity = 0),
        ("uncompressed key", |t| t.p_seller_parity = 4),
        ("no point", |t| {
            (t.p_seller_x, t.maker_key) = ([0xff; 32], [0xff; 32])
        }),
        ("one atom lots", |t| {
            (t.min_lot, t.price_sat_num) = (1, 10_000)
        }),
        ("no bond", |t| t.b_min_res = 0),
        ("commission of all", |t| t.b_min = 10_000),
        ("huge commission", |t| t.b_min = u32::MAX),
        ("zero denominator", |t| t.price_sat_den = 0),
        ("zero price", |t| t.price_sat_num = 0),
        ("dust lots", |t| t.min_lot = 200),
        ("more than all bitcoin", |t| t.price_sat_num = u64::MAX),
        ("empty order", |t| t.expected_n_total = 0),
        ("lot above the amount", |t| {
            t.expected_n_total = t.min_lot - 1
        }),
        ("lot inverted", |t| t.min_lot = u64::MAX),
    ];
    for base in [prepaid(), drip()] {
        for (name, change) in cases {
            let mut t = base;
            change(&mut t);
            let t = rebound(t);
            assert!(
                matches!(verify(&t), Err(E::Bounds(_))),
                "{name}: {:?}",
                verify(&t)
            );
        }
    }
    // 545 and 546 satoshis for the least lot.
    for (num, ok) in [(545, false), (546, true)] {
        let t = PayLockCovenantTerms {
            price_sat_num: num,
            price_sat_den: 1_000,
            ..prepaid()
        };
        assert_eq!(rebound(t).validate().is_ok(), ok);
    }
    // A vault of another order, and a vault under SEQ_DRIP.
    let bad = PayLockCovenantTerms {
        pair_salt: [1; 32],
        ..prepaid()
    };
    assert_eq!(bad.validate(), Err(E::Script));
    for bad in [
        PayLockCovenantTerms {
            pair_salt: n(1),
            ..drip()
        },
        PayLockCovenantTerms {
            credit_cov_hash: n(1),
            ..drip()
        },
        // A lot of 1,999 atoms pays no commission at 5 basis points.
        PayLockCovenantTerms {
            min_lot: 1_999,
            ..drip()
        },
        // The lot fits, but not with its commission.
        PayLockCovenantTerms {
            expected_n_total: 2_000,
            ..drip()
        },
    ] {
        assert!(matches!(bad.validate(), Err(E::Bounds(_))));
    }
    assert_eq!(
        PayLockCovenantTerms {
            expected_n_total: 2_001,
            ..drip()
        }
        .validate(),
        Ok(())
    );
}

#[test]
fn only_fill_above_all_bitcoin() {
    // The least lot of 2,000 atoms costs all bitcoin, so no greater fill is legal.
    let t = PayLockCovenantTerms {
        price_sat_num: 1_050_000_000_000,
        price_sat_den: 1,
        ..drip()
    };
    let too_dear = Err(E::Bounds("price of the maximal fill"));
    for (fee_mode, expected_n_total, want) in [
        (FeeMode::SeqDrip, 2_001, Ok(())),
        (FeeMode::SeqDrip, 2_002, too_dear),
        (FeeMode::SeqDrip, 4_001, too_dear),
        (FeeMode::SeqDrip, 4_002, Ok(())),
        (FeeMode::PrepaidCredit, 2_000, Ok(())),
        (FeeMode::PrepaidCredit, 2_001, too_dear),
        (FeeMode::PrepaidCredit, 3_999, too_dear),
        (FeeMode::PrepaidCredit, 4_000, Ok(())),
    ] {
        let t = rebound(PayLockCovenantTerms {
            fee_mode,
            expected_n_total,
            ..t
        });
        assert_eq!(t.validate(), want, "{fee_mode:?} {expected_n_total}");
    }

    // Small orders are valid exactly when some fill is legal and payable.
    for (b_min, min_lot) in [(0, 2), (5_000, 2), (9_999, 2), (3_333, 4)] {
        for fee_mode in [FeeMode::SeqDrip, FeeMode::PrepaidCredit] {
            for extra in [0, 1] {
                let t = PayLockCovenantTerms {
                    fee_mode,
                    b_min,
                    min_lot,
                    price_sat_num: MAX_PAYMENT_SAT / (min_lot + extra),
                    ..t
                };
                for expected_n_total in t.gross(min_lot).unwrap()..20 {
                    let t = rebound(PayLockCovenantTerms {
                        expected_n_total,
                        ..t
                    });
                    let fillable = (min_lot..=expected_n_total)
                        .any(|f| t.split(f).is_ok() && t.price(f) <= MAX_PAYMENT_SAT.into());
                    assert_eq!(t.validate().is_ok(), fillable, "{t:?}");
                }
            }
        }
    }

    // The program overflows when it checks that no greater fill fits.
    let wide = PayLockCovenantTerms {
        b_min: 9_999,
        min_lot: 1 << 63,
        price_sat_num: 1,
        price_sat_den: 1 << 20,
        expected_n_total: u64::MAX,
        ..t
    };
    assert_eq!(wide.validate(), Err(E::Bounds("amount with commission")));
}

#[test]
fn prepaid_remainders_and_credit() {
    let t = prepaid();
    let order = verify(&t).unwrap();
    for (fill, want) in [
        (1_000, Ok(())),
        (99_000, Ok(())),
        (100_000, Ok(())),
        (99_001, Err(E::Slack)),
        (99_999, Err(E::Slack)),
        (999, Err(E::Bounds("fill"))),
        (0, Err(E::Bounds("fill"))),
        (100_001, Err(E::Bounds("fill"))),
    ] {
        assert_eq!(
            order.reserve(&reservation(&t, fill)).map(drop),
            want,
            "{fill}"
        );
    }
    let whole = order.reserve(&reservation(&t, 100_000)).unwrap();
    assert_eq!(
        (whole.remainder, whole.credits_left),
        (None, 250_000 - 233_334)
    );
    // At a third of a satoshi, this split rounds up twice.
    let t = rebound(PayLockCovenantTerms {
        price_sat_num: 1,
        price_sat_den: 3,
        min_lot: 3_000,
        expected_n_total: 30_000,
        ..t
    });
    let fund = |credits| {
        PayLockOrder::verify(&policy(), &order_coin(&t), Some(&vault_coin(&t, credits))).unwrap()
    };
    for (fill, credits, ok) in [
        (10_001, 10_001, true),
        (10_001, 10_000, false),
        (9_999, 10_000, true),
    ] {
        let want = if ok { Ok(()) } else { Err(E::Credit) };
        assert_eq!(
            fund(credits).reserve(&reservation(&t, fill)).map(drop),
            want
        );
    }
}

#[test]
fn prepaid_credit_for_a_forced_split() {
    // The whole order costs more than the greatest payment, so its only legal
    // fill is one half, and the price of each half rounds up.
    let t = rebound(PayLockCovenantTerms {
        price_sat_num: 2_099_300_233_255,
        price_sat_den: 3,
        min_lot: 3_001,
        expected_n_total: 6_002,
        ..prepaid()
    });
    let credits = 4_199_999_999_998_837;
    assert_eq!(t.price(6_002), u128::from(credits));
    assert_eq!(2 * t.price(3_001), u128::from(credits) + 1);
    let fund =
        |credits| PayLockOrder::verify(&policy(), &order_coin(&t), Some(&vault_coin(&t, credits)));
    assert_eq!(fund(credits), Err(E::Credit));
    let lock = fund(credits + 1)
        .unwrap()
        .reserve(&reservation(&t, 3_001))
        .unwrap();
    assert_eq!(u128::from(lock.credits_left), t.price(3_001));
}

#[test]
fn drip_slack_is_at_most_one_atom() {
    let t = drip();
    assert_eq!(
        (t.gross(99_950), t.gross(99_951)),
        (Ok(99_999), Ok(100_000))
    );
    assert_eq!(t.split(99_951), Ok((100_000, 49, 0)));
    // One atom is left, but a greater fill fits.
    assert_eq!(t.split(99_950), Err(E::Slack));
    for dead in [98_000, 99_000, 99_949] {
        assert_eq!(t.split(dead), Err(E::Slack));
    }
    assert_eq!(t.split(99_952), Err(E::Bounds("fill")));
    assert_eq!(t.split(40_000), Ok((40_020, 20, 59_980)));
    // The commission steps up here, so the last atom cannot be sold.
    let jump = PayLockCovenantTerms {
        expected_n_total: 4_001,
        ..t
    };
    assert_eq!(jump.split(3_999), Ok((4_001, 2, 0)));
    // The least remainder is a lot with its commission.
    let edge = PayLockCovenantTerms {
        expected_n_total: 40_020 + 2_001,
        ..t
    };
    assert_eq!(edge.split(40_000), Ok((40_020, 20, 2_001)));
    let edge = PayLockCovenantTerms {
        expected_n_total: 40_020 + 2_000,
        ..t
    };
    assert_eq!(edge.split(40_000), Err(E::Slack));

    // Every fill of small orders against the rule over unbounded integers.
    for (bps, lot) in [(0u32, 2u64), (5_000, 2), (9_999, 2), (3_333, 4)] {
        let g = |x: u64| x + x * u64::from(bps) / 10_000;
        for total in g(lot)..g(lot) + 12 {
            let t = PayLockCovenantTerms {
                b_min: bps,
                min_lot: lot,
                price_sat_num: 300,
                price_sat_den: 1,
                expected_n_total: total,
                ..t
            };
            assert_eq!(t.validate(), Ok(()));
            for fill in lot..=total {
                let partial = g(fill) + g(lot) <= total;
                let terminal = g(fill) <= total && total < g(fill + 1);
                match t.split(fill) {
                    Ok((locked, drip, rest)) => {
                        assert!(partial != terminal);
                        assert_eq!(locked + rest, total);
                        assert_eq!(rest > 0, partial);
                        let slack = drip - (g(fill) - fill);
                        assert!(slack <= u64::from(terminal));
                    }
                    Err(_) => assert!(!partial && !terminal),
                }
            }
        }
    }
    let wide = PayLockCovenantTerms {
        expected_n_total: u64::MAX,
        b_min: 9_999,
        ..t
    };
    assert_eq!(
        wide.split(u64::MAX),
        Err(E::Bounds("amount with commission"))
    );
}

#[test]
fn drip_reservation_has_no_vault() {
    let t = drip();
    let order = verify(&t).unwrap();
    let lock = order.reserve(&reservation(&t, 40_000)).unwrap();
    assert_eq!((lock.locked, lock.drip, lock.credits_left), (40_020, 20, 0));
    for (next, total) in [(lock.refund, 40_020), (lock.remainder.unwrap(), 59_980)] {
        assert_eq!(
            next,
            PayLockCovenantTerms {
                expected_n_total: total,
                ..t
            }
        );
        assert!(verify(&next).is_ok());
    }
}

#[test]
fn prices_and_heights() {
    let t = prepaid();
    let order = verify(&t).unwrap();
    let good = reservation(&t, 40_000);
    for p_sat in [93_333, 93_335, 0, u64::MAX] {
        let r = PayLockReservation { p_sat, ..good };
        assert_eq!(order.reserve(&r), Err(E::Price));
    }
    let max = PayLockCovenantTerms {
        price_sat_num: MAX_PAYMENT_SAT / 1_000,
        price_sat_den: 1,
        ..drip()
    };
    let order_max = PayLockCovenantTerms {
        min_lot: 1_000,
        b_min: 0,
        ..max
    };
    let free = PayLockPolicy {
        b_min: 0,
        ..policy()
    };
    let order_max = PayLockOrder::verify(&free, &order_coin(&order_max), None).unwrap();
    assert!(order_max
        .reserve(&reservation(order_max.terms(), 1_000))
        .is_ok());
    assert_eq!(
        order_max.reserve(&reservation(order_max.terms(), 1_001)),
        Err(E::Bounds("payment"))
    );

    let at = |f_res| order.reserve(&PayLockReservation { f_res, ..good });
    for f_res in [840_000 - 2_016, 840_000, LOCKTIME_THRESHOLD - 301] {
        assert!(at(f_res).is_ok());
    }
    for f_res in [
        0,
        840_000 - 2_017,
        LOCKTIME_THRESHOLD - 300,
        u32::MAX - 299,
        u32::MAX,
    ] {
        assert_eq!(at(f_res), Err(E::Bounds("reservation height")));
    }
    let lock = at(900_000).unwrap();
    for (tip, target, want) in [
        (900_000, 3, Ok(())),
        (900_007, 3, Ok(())),
        (900_009, 1, Ok(())),
        (900_008, 3, Err(E::Expired)),
        (900_010, 1, Err(E::Expired)),
        // Cancellation is already due, and no payment confirms in zero blocks.
        (900_010, 0, Err(E::Bounds("confirmation target"))),
        (900_000, 0, Err(E::Bounds("confirmation target"))),
        (900_300, 1, Err(E::Expired)),
        (u32::MAX, u32::MAX, Err(E::Expired)),
        (
            899_999,
            3,
            Err(E::Bounds("reservation height above the Bitcoin tip")),
        ),
    ] {
        assert_eq!(lock.check_window(tip, target), want);
    }
}
