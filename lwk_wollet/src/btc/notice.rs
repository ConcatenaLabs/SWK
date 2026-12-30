//! The buyer's notice of a payment lock: "this bitcoin is set aside for this lock".
//!
//! A seller locks its asset before the buyer pays, so a buyer who never pays holds the asset
//! for hours at no cost. Before the seller locks, the buyer names the outputs it will pay
//! from and signs, with the key that owns each, that they are set aside for this one lock.
//! The seller shows the notice to other sellers, who then refuse the same output while the
//! lock is open. The signature is the owner's: nobody can set aside another's bitcoin, and
//! nothing of it can move bitcoin.
//!
//! The signature is BIP-322's (simple form): the wallet signs [`unsigned`], a transaction that
//! spends an output which exists nowhere, as it signs any other. The notice carries its
//! witness.

use crate::bitcoin::absolute::LockTime;
use crate::bitcoin::consensus::encode::{deserialize, serialize};
use crate::bitcoin::hashes::{sha256, Hash, HashEngine};
use crate::bitcoin::script::{Builder, PushBytesBuf};
use crate::bitcoin::transaction::Version;
use crate::bitcoin::{
    opcodes, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};

use super::paylock::{hex_decode, hex_encode, verify_key_spend, PayLockTerms};
use crate::Error;

fn gen(m: impl Into<String>) -> Error {
    Error::Generic(m.into())
}

/// What the owner of `coin` signs. `maker` is the key the maker signs its offers with, in hex.
pub fn message(terms: &PayLockTerms, coin: &OutPoint, maker: &str) -> Result<String, Error> {
    if maker.len() != 66 || hex_decode(maker).is_err() {
        return Err(gen("the maker's key is 33 bytes, in hex"));
    }
    Ok(format!(
        "SeqDEX swap: this bitcoin is set aside to pay for one lock.\n\
         Bitcoin output: {}:{}\nLock: {}\nBitcoin block it ends at: {}\nMaker: {}",
        coin.txid,
        coin.vout,
        hex_encode(terms.tree()?.script_pubkey.as_bytes()),
        terms.deadline,
        maker.to_lowercase()
    ))
}

/// BIP-322's first transaction: its one output pays `script`, and it can never be mined.
pub fn to_spend(message: &str, script: &ScriptBuf) -> Transaction {
    let tag = sha256::Hash::hash(b"BIP0322-signed-message");
    let mut e = sha256::Hash::engine();
    e.input(tag.as_byte_array());
    e.input(tag.as_byte_array());
    e.input(message.as_bytes());
    let hash = sha256::Hash::from_engine(e).to_byte_array();
    Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::all_zeros(), u32::MAX),
            script_sig: Builder::new()
                .push_opcode(opcodes::OP_0)
                .push_slice(PushBytesBuf::from(hash))
                .into_script(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: script.clone(),
        }],
    }
}

/// BIP-322's second transaction, which the owner of `script` signs: it spends the first, at
/// a value of zero.
pub fn unsigned(message: &str, script: &ScriptBuf) -> Transaction {
    Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(to_spend(message, script).compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: Builder::new()
                .push_opcode(opcodes::all::OP_RETURN)
                .into_script(),
        }],
    }
}

/// The signature a notice carries, from the transaction the wallet signed: its witness, hex.
pub fn signature(signed: &Transaction) -> Result<String, Error> {
    match signed.input.as_slice() {
        [i] if !i.witness.is_empty() => Ok(hex_encode(&serialize(&i.witness))),
        _ => Err(gen("the notice is not signed")),
    }
}

/// Checks that the owner of `script`, a P2WPKH or P2TR key-path output, signed `message`.
pub fn verify(message: &str, script: &ScriptBuf, signature: &str) -> Result<(), Error> {
    if signature.len() > 400 {
        return Err(gen("the notice's signature is too long"));
    }
    let mut tx = unsigned(message, script);
    tx.input[0].witness =
        deserialize(&hex_decode(signature)?).map_err(|e| gen(format!("the notice: {e}")))?;
    let prev = [TxOut {
        value: Amount::ZERO,
        script_pubkey: script.clone(),
    }];
    match verify_key_spend(&tx, &prev, 0) {
        Ok(true) => Ok(()),
        Ok(false) => Err(gen(
            "the bitcoin is at an address of a kind that cannot sign the notice",
        )),
        Err(_) => Err(gen("the notice is not signed by the bitcoin's owner")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin::secp256k1::{Message, Secp256k1};
    use crate::bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use crate::bitcoin::{ecdsa, CompressedPublicKey, PrivateKey};

    /// The key and the hashes are BIP-322's own test vectors.
    #[test]
    fn the_transactions_are_bip322s() {
        let secp = Secp256k1::new();
        let k =
            PrivateKey::from_wif("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k").unwrap();
        let pk = CompressedPublicKey(k.public_key(&secp).inner);
        let spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
        for (m, first, second) in [
            (
                "",
                "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7",
                "1e9654e951a5ba44c8604c4de6c67fd78a27e81dcadcfe1edf638ba3aaebaed6",
            ),
            (
                "Hello World",
                "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b",
                "88737ae86f2077145f93cc4b153ae9a1cb8d56afa511988c149c5c8c9d93bddf",
            ),
        ] {
            assert_eq!(to_spend(m, &spk).compute_txid().to_string(), first);
            let mut t = unsigned(m, &spk);
            assert_eq!(t.compute_txid().to_string(), second);
            assert!(signature(&t).is_err());
            let h = SighashCache::new(&t)
                .p2wpkh_signature_hash(0, &spk, Amount::ZERO, EcdsaSighashType::All)
                .unwrap();
            let sig = secp.sign_ecdsa(&Message::from_digest(h.to_byte_array()), &k.inner);
            t.input[0].witness = Witness::p2wpkh(&ecdsa::Signature::sighash_all(sig), &pk.0);
            let sig = signature(&t).unwrap();
            verify(m, &spk, &sig).unwrap();
            let e = verify("Hello", &spk, &sig).unwrap_err().to_string();
            assert!(e.contains("not signed by"), "{e}");
            // Another's output, and a script no key alone spends.
            let other = ScriptBuf::from([&[0x00, 0x14][..], &[9; 20]].concat());
            assert!(verify(m, &other, &sig).is_err());
            let p2wsh = ScriptBuf::from([&[0x00, 0x20][..], &[9; 32]].concat());
            let e = verify(m, &p2wsh, &sig).unwrap_err().to_string();
            assert!(e.contains("of a kind"), "{e}");
            assert!(verify(m, &spk, "00").is_err() && verify(m, &spk, "zz").is_err());
        }
    }
}
