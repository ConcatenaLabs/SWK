//! Which signature hash types a signer makes.
//!
//! A signature commits to the parts of a transaction its hash type names and to nothing else, so
//! a signer makes a type only when what the signature leaves free can be said. Every caller is
//! refused a type that covers no output: `none` in any combination, and `single` on an input that
//! has no output at its index (a segwit v0 signature then hashes no output); and a type that
//! carries the rangeproof flag or is not defined, listed or not. A caller that lists the types it
//! allows gets `default` (taproot), `all` and those types only; the default signing calls list none.
//!
//! Each refusal carries a stable code ([`SighashRefusal::code`]) so that an application can put its
//! own words on it; the [`std::fmt::Display`] text is a neutral sentence.

use std::fmt;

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

/// Why a signer does not make a signature of some hash type on some input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SighashRefusal {
    /// `none` in any combination: the signature would cover no output.
    CoversNoOutput {
        /// The input's index
        input: usize,
        /// The hash type asked for
        sighash: u32,
    },
    /// `single` on an input with no output at its index: the signature would cover no output.
    NoOutputAtIndex {
        /// The input's index
        input: usize,
        /// The hash type asked for
        sighash: u32,
    },
    /// A type the signer makes, but not one the caller allowed.
    NotAllowed {
        /// The input's index
        input: usize,
        /// The hash type asked for
        sighash: u32,
    },
    /// The Elements rangeproof flag (0x40).
    RangeproofFlag {
        /// The input's index
        input: usize,
        /// The hash type asked for
        sighash: u32,
    },
    /// Any other value.
    Unsupported {
        /// The input's index
        input: usize,
        /// The hash type asked for
        sighash: u32,
    },
}

impl SighashRefusal {
    /// A stable code for the refusal, for an application to word it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::CoversNoOutput { .. } => "sighash-covers-no-output",
            Self::NoOutputAtIndex { .. } => "sighash-no-output-at-index",
            Self::NotAllowed { .. } => "sighash-not-allowed",
            Self::RangeproofFlag { .. } => "sighash-rangeproof-flag",
            Self::Unsupported { .. } => "sighash-unsupported",
        }
    }
    /// The input the refused signature was for.
    pub fn input(&self) -> usize {
        match self {
            Self::CoversNoOutput { input, .. }
            | Self::NoOutputAtIndex { input, .. }
            | Self::NotAllowed { input, .. }
            | Self::RangeproofFlag { input, .. }
            | Self::Unsupported { input, .. } => *input,
        }
    }
    /// The hash type asked for.
    pub fn sighash(&self) -> u32 {
        match self {
            Self::CoversNoOutput { sighash, .. }
            | Self::NoOutputAtIndex { sighash, .. }
            | Self::NotAllowed { sighash, .. }
            | Self::RangeproofFlag { sighash, .. }
            | Self::Unsupported { sighash, .. } => *sighash,
        }
    }
}

impl fmt::Display for SighashRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (i, name) = (self.input(), sighash_type_name(self.sighash()));
        match self {
            Self::CoversNoOutput { .. } => write!(
                f,
                "input {i}: hash type {name} would cover no output; it is never signed"
            ),
            Self::NoOutputAtIndex { .. } => write!(
                f,
                "input {i}: hash type {name}, and there is no output {i}, so it would cover no output; it is never signed"
            ),
            Self::NotAllowed { .. } => {
                write!(f, "input {i}: hash type {name} is not one the caller allowed")
            }
            Self::RangeproofFlag { .. } => write!(
                f,
                "input {i}: hash type {name} carries the rangeproof flag, which is not signed"
            ),
            Self::Unsupported { .. } => write!(f, "input {i}: hash type {name} is not signed"),
        }
    }
}

/// Why a name given as an allowed hash type is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SighashNameRefusal {
    /// `none` or `none|anyonecanpay`: never signed, so never allowed.
    CoversNoOutput(String),
    /// Not a name of the kit's.
    Unknown(String),
}

impl SighashNameRefusal {
    /// A stable code for the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::CoversNoOutput(_) => "sighash-name-covers-no-output",
            Self::Unknown(_) => "sighash-name-unknown",
        }
    }
    /// The name given.
    pub fn name(&self) -> &str {
        match self {
            Self::CoversNoOutput(n) | Self::Unknown(n) => n,
        }
    }
}

impl fmt::Display for SighashNameRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CoversNoOutput(n) => {
                write!(f, "hash type \"{n}\" covers no output and is never signed")
            }
            Self::Unknown(n) => write!(
                f,
                "\"{n}\" is not a hash type name (all, single, all|anyonecanpay, single|anyonecanpay)"
            ),
        }
    }
}

/// The value of a type a caller may allow besides `all`, from the kit's name: `single`,
/// `all|anyonecanpay`, `single|anyonecanpay` (case and surrounding spaces ignored).
pub fn allowed_sighash_from_name(name: &str) -> Result<u32, SighashNameRefusal> {
    let n = name.trim();
    match n.to_ascii_lowercase().as_str() {
        "all" => Ok(0x01),
        "single" => Ok(0x03),
        "all|anyonecanpay" => Ok(0x81),
        "single|anyonecanpay" => Ok(0x83),
        "none" | "none|anyonecanpay" => Err(SighashNameRefusal::CoversNoOutput(n.to_string())),
        _ => Err(SighashNameRefusal::Unknown(n.to_string())),
    }
}

/// Why a signer refuses to sign input `input` with hash type `t` in a transaction of `n_outputs`
/// outputs, or `None` when it signs it. `allowed`: the types the caller allows besides `default`
/// and `all` (an empty list allows those two only); `None` allows every type not refused for all
/// callers, so `single`, `all|anyonecanpay` and `single|anyonecanpay` too.
pub fn sighash_refusal(
    input: usize,
    t: u32,
    n_outputs: usize,
    allowed: Option<&[u32]>,
) -> Option<SighashRefusal> {
    let sighash = t;
    if t <= 0xff && (t & 0x1f) == 0x02 {
        return Some(SighashRefusal::CoversNoOutput { input, sighash });
    }
    if t <= 0xff && (t & 0x1f) == 0x03 && input >= n_outputs {
        return Some(SighashRefusal::NoOutputAtIndex { input, sighash });
    }
    match t {
        0x00 | 0x01 => None,
        0x03 | 0x81 | 0x83 => match allowed {
            Some(list) if !list.contains(&t) => Some(SighashRefusal::NotAllowed { input, sighash }),
            _ => None,
        },
        0x41 | 0x43 | 0xc1 | 0xc3 => Some(SighashRefusal::RangeproofFlag { input, sighash }),
        _ => Some(SighashRefusal::Unsupported { input, sighash }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_type() {
        fn code(i: usize, t: u32, n: usize, a: Option<&[u32]>) -> Option<&'static str> {
            sighash_refusal(i, t, n, a).map(|r| r.code())
        }
        // refused for every caller
        for t in [0x02, 0x82, 0x42, 0xc2] {
            assert_eq!(code(0, t, 2, None), Some("sighash-covers-no-output"));
        }
        assert_eq!(code(2, 0x83, 2, None), Some("sighash-no-output-at-index"));
        assert_eq!(
            code(2, 0x03, 2, Some(&[0x03])),
            Some("sighash-no-output-at-index")
        );
        // signed without a list
        for t in [0x00, 0x01, 0x03, 0x81, 0x83] {
            assert_eq!(code(0, t, 2, None), None, "{t:#x}");
        }
        // with a list: all and default, and the listed ones
        let list: &[u32] = &[0x83];
        for t in [0x00, 0x01, 0x83] {
            assert_eq!(code(0, t, 2, Some(list)), None, "{t:#x}");
        }
        assert_eq!(code(0, 0x03, 2, Some(list)), Some("sighash-not-allowed"));
        assert_eq!(code(0, 0x81, 2, Some(list)), Some("sighash-not-allowed"));
        // an empty list: all and default only
        for t in [0x00, 0x01] {
            assert_eq!(code(0, t, 2, Some(&[])), None, "{t:#x}");
        }
        for t in [0x03, 0x81, 0x83] {
            assert_eq!(
                code(0, t, 2, Some(&[])),
                Some("sighash-not-allowed"),
                "{t:#x}"
            );
        }
        // the rangeproof flag and undefined values: every caller, listed or not
        for t in [0x41, 0x43, 0xc1, 0xc3] {
            let listed = [t];
            for a in [None, Some(list), Some(&listed)] {
                assert_eq!(code(0, t, 2, a), Some("sighash-rangeproof-flag"), "{t:#x}");
            }
        }
        for t in [0x04, 0x80, 0xff, 0x61, 0x101] {
            let listed = [t];
            for a in [None, Some(list), Some(&listed)] {
                assert_eq!(code(0, t, 2, a), Some("sighash-unsupported"), "{t:#x}");
            }
        }
        let r = sighash_refusal(1, 0x03, 2, Some(list)).unwrap();
        assert_eq!((r.input(), r.sighash()), (1, 0x03));
        assert_eq!(
            r.to_string(),
            "input 1: hash type single is not one the caller allowed"
        );
        assert_eq!(allowed_sighash_from_name(" Single|AnyoneCanPay "), Ok(0x83));
        assert_eq!(
            allowed_sighash_from_name("none").unwrap_err().code(),
            "sighash-name-covers-no-output"
        );
        assert_eq!(
            allowed_sighash_from_name("SIGHASH_SINGLE")
                .unwrap_err()
                .code(),
            "sighash-name-unknown"
        );
    }
}
