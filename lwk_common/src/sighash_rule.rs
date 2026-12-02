//! Which signature hash types a wallet signs with.
//!
//! A signature commits to the parts of a transaction its hash type names and to nothing else, so
//! a wallet signs a type only when it can say what the signature leaves free. Every caller is
//! refused a type that covers no output: `none` in any combination, and `single` on an input that
//! has no output at its index (a segwit v0 signature then hashes no output). A caller that lists
//! the types it allows gets `default` (taproot), `all` and those types only.

/// The name of a signature hash type as the kit spells it (`all`, `single|anyonecanpay`, ...), or
/// its value in hex.
pub fn sighash_type_name(t: u32) -> String {
    match t {
        0x00 => "default".into(),
        0x01 => "all".into(),
        0x02 => "none".into(),
        0x03 => "single".into(),
        0x81 => "all|anyonecanpay".into(),
        0x82 => "none|anyonecanpay".into(),
        0x83 => "single|anyonecanpay".into(),
        t => format!("{t:#04x}"),
    }
}

/// The value of a type a caller may allow besides `all`, from the kit's name: `single`,
/// `all|anyonecanpay`, `single|anyonecanpay` (case and surrounding spaces ignored). A `none` type
/// is refused here, since nothing signs it.
pub fn allowed_sighash_from_name(name: &str) -> Result<u32, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(0x01),
        "single" => Ok(0x03),
        "all|anyonecanpay" => Ok(0x81),
        "single|anyonecanpay" => Ok(0x83),
        "none" | "none|anyonecanpay" => Err(format!(
            "allowSighash: \"{}\" covers no output, and this wallet never signs it",
            name.trim()
        )),
        _ => Err(format!(
            "allowSighash: \"{name}\" is not a hash type name (all, single, all|anyonecanpay, single|anyonecanpay)"
        )),
    }
}

/// Why a wallet refuses to sign input `input` with hash type `t` in a transaction of `n_outputs`
/// outputs, as a sentence for the person who asked, or `None` when it signs it. `allowed`: the
/// types the caller allows besides `default` and `all`; `None` allows every type not refused for
/// all callers.
pub fn sighash_refusal(
    input: usize,
    t: u32,
    n_outputs: usize,
    allowed: Option<&[u32]>,
) -> Option<String> {
    let at = format!(
        "input {input} asks for a signature with hash type {}",
        sighash_type_name(t)
    );
    if t <= 0xff && (t & 0x1f) == 0x02 {
        return Some(format!("{at}: it would cover none of the outputs, so anyone could send the coin anywhere; this wallet never signs that"));
    }
    if t <= 0xff && (t & 0x1f) == 0x03 && input >= n_outputs {
        return Some(format!("{at}, and the transaction has no output {input}: the signature would cover no output; this wallet never signs that"));
    }
    let allowed = allowed?;
    if t == 0x00 || t == 0x01 || allowed.contains(&t) {
        return None;
    }
    Some(if matches!(t, 0x03 | 0x81 | 0x83) {
        format!(
            "{at}, which the site did not declare (allowSighash: \"{}\")",
            sighash_type_name(t)
        )
    } else if t <= 0xff && t & !0xc3 == 0 && t & 0x40 != 0 && matches!(t & 0x1f, 0x01 | 0x03) {
        format!("{at} (the rangeproof flag), which this wallet does not sign with")
    } else {
        format!("{at}, which this wallet does not sign with")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_type() {
        // refused for every caller
        for t in [0x02, 0x82, 0x42, 0xc2] {
            assert!(sighash_refusal(0, t, 2, None)
                .unwrap()
                .contains("cover none of the outputs"));
        }
        assert!(sighash_refusal(2, 0x83, 2, None)
            .unwrap()
            .contains("has no output 2"));
        assert!(sighash_refusal(2, 0x03, 2, Some(&[0x03]))
            .unwrap()
            .contains("has no output 2"));
        // signed without a list
        for t in [0x00, 0x01, 0x03, 0x81, 0x83] {
            assert_eq!(sighash_refusal(0, t, 2, None), None, "{t:#x}");
        }
        // with a list: all and default, and the listed ones
        let list: &[u32] = &[0x83];
        assert_eq!(sighash_refusal(0, 0x01, 2, Some(list)), None);
        assert_eq!(sighash_refusal(0, 0x00, 2, Some(list)), None);
        assert_eq!(sighash_refusal(0, 0x83, 2, Some(list)), None);
        assert!(sighash_refusal(0, 0x03, 2, Some(list))
            .unwrap()
            .ends_with("which the site did not declare (allowSighash: \"single\")"));
        assert!(sighash_refusal(0, 0x81, 2, Some(list))
            .unwrap()
            .contains("all|anyonecanpay"));
        for t in [0x41, 0xc1, 0xc3] {
            assert!(sighash_refusal(0, t, 2, Some(list))
                .unwrap()
                .contains("the rangeproof flag"));
        }
        for t in [0x04, 0x80, 0xff, 0x61, 0x101] {
            let why = sighash_refusal(0, t, 2, Some(list)).unwrap();
            assert!(
                why.ends_with(", which this wallet does not sign with"),
                "{why}"
            );
            assert!(!why.contains("rangeproof"), "{why}");
        }
        assert_eq!(allowed_sighash_from_name(" Single|AnyoneCanPay "), Ok(0x83));
        assert!(allowed_sighash_from_name("none")
            .unwrap_err()
            .contains("never signs it"));
        assert!(allowed_sighash_from_name("SIGHASH_SINGLE")
            .unwrap_err()
            .contains("is not a hash type name"));
    }
}
