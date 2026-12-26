//! Templates, instances and the outputs they derive.
//!
//! A template is read with `sequentia-contracts`' own reader (the reference
//! implementation of the descriptor specification), checked with the pinned
//! compiler from the source texts it was handed, and its Simplicity leaves are
//! kept compiled so a spend can be run against its final transaction.

use std::collections::BTreeMap;
use std::sync::Arc;

pub use sequentia_contracts::descriptor::Node;
use sequentia_contracts::descriptor::{
    parse_json, Descriptor, Model, Param, Path2, ScriptItem, SimplicityLeaf, TreeDerived,
    WitnessValue, NUMS_KEY,
};
use serde::Serialize;
use serde_json::Value;
use simplicityhl::elements::taproot::ControlBlock;
use simplicityhl::elements::Script;
use simplicityhl::CompiledProgram;

use crate::error::Error;
use crate::hex::{hex, unhex};

/// BIP68's type flag: a relative lock counted in units of 512 seconds.
pub const SEQUENCE_TIME_FLAG: u32 = 1 << 22;
/// BIP68's disable flag.
pub const SEQUENCE_DISABLE_FLAG: u32 = 1 << 31;
/// BIP65's lock-time domain boundary: values strictly below are block heights,
/// values at or above are Unix timestamps.
pub const LOCK_TIME_THRESHOLD: u32 = 500_000_000;

/// A checked template: its descriptor, its model, and each Simplicity leaf
/// compiled from the text it was handed.
#[derive(Clone)]
pub struct Template {
    descriptor: Descriptor,
    model: Model,
    programs: BTreeMap<String, Arc<CompiledProgram>>,
    sources: BTreeMap<String, String>,
}

impl std::fmt::Debug for Template {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Template")
            .field("hash", &self.descriptor.template_hash)
            .finish()
    }
}

/// What a spending path needs, as a wallet shows and supplies it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PathInfo {
    pub name: String,
    pub who: String,
    pub effect: String,
    /// `simplicity`, `tapscript`, `unreadable` or `key`.
    pub kind: String,
    /// The leaf it spends; `None` for the key path.
    pub leaf: Option<String>,
    /// Each value the spend's witness carries, in order.
    pub witness: Vec<WitnessNeed>,
    /// The parameter whose value is the BIP68 sequence the input must carry,
    /// when the leaf checks one with `OP_CHECKSEQUENCEVERIFY`.
    pub sequence_param: Option<String>,
    /// The parameter whose value is the lock time the transaction must carry,
    /// when the leaf checks one with `OP_CHECKLOCKTIMEVERIFY`.
    pub lock_time_param: Option<String>,
}

/// One witness value of a path.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WitnessNeed {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// `param:<NAME>`, `slot:<NAME>`, `signature:<KEY PARAM>` or `spender`.
    pub source: String,
}

impl Template {
    /// Reads and checks a descriptor. `sources` maps each Simplicity leaf's
    /// `source` name to its text with the helper includes resolved (what
    /// `seqc expand` prints): every check `seqc descriptor check` makes,
    /// including compiling each source with the pinned compiler and comparing
    /// its root, witness and cost bound with the descriptor's.
    pub fn new(descriptor_json: &str, sources: &BTreeMap<String, String>) -> Result<Self, Error> {
        let descriptor = Descriptor::parse(descriptor_json).map_err(Error::Descriptor)?;
        descriptor
            .validate_sources(sources)
            .map_err(Error::Descriptor)?;
        let model = descriptor.model().map_err(Error::Descriptor)?;
        let mut programs = BTreeMap::new();
        let mut leaf_sources = BTreeMap::new();
        for (leaf, _) in model.tree.leaves() {
            if let Node::Simplicity { name, program } = leaf {
                let text = &sources[&program.source];
                leaf_sources.insert(name.clone(), text.clone());
                let compiled =
                    sequentia_contracts::compile_expanded(text, simplicityhl::Arguments::default())
                        .map_err(Error::Descriptor)?;
                programs.insert(name.clone(), Arc::new(compiled));
            }
        }
        Ok(Template {
            descriptor,
            model,
            programs,
            sources: leaf_sources,
        })
    }

    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    pub fn model(&self) -> &Model {
        &self.model
    }

    /// The template hash: its identity.
    pub fn hash(&self) -> &str {
        &self.descriptor.template_hash
    }

    fn field(&self, key: &str) -> Option<&Value> {
        self.descriptor.template.get(key)
    }

    /// The name the template gives itself. Only a registry vouches for a name.
    pub fn self_name(&self) -> String {
        self.field("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    pub fn version(&self) -> u64 {
        self.field("version").and_then(Value::as_u64).unwrap_or(0)
    }

    pub fn summary(&self) -> String {
        self.field("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    pub fn params(&self) -> &[Param] {
        &self.model.params
    }

    pub fn slots(&self) -> &[Param] {
        &self.model.slots
    }

    /// The parameter or slot of this name, and whether it is a slot.
    pub fn field_param(&self, name: &str) -> Option<(&Param, bool)> {
        self.model
            .params
            .iter()
            .find(|p| p.name == name)
            .map(|p| (p, false))
            .or_else(|| {
                self.model
                    .slots
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| (p, true))
            })
    }

    /// A leaf of the tree, by name.
    pub fn leaf(&self, name: &str) -> Option<&Node> {
        self.model
            .tree
            .leaves()
            .into_iter()
            .map(|(n, _)| n)
            .find(|n| n.name() == Some(name))
    }

    /// The compiled program of a Simplicity leaf.
    pub fn program(&self, leaf: &str) -> Option<&Arc<CompiledProgram>> {
        self.programs.get(leaf)
    }

    /// The resolved source text of a Simplicity leaf.
    pub fn source_text(&self, leaf: &str) -> Option<&str> {
        self.sources.get(leaf).map(String::as_str)
    }

    /// The Simplicity leaf's descriptor entry.
    pub fn simplicity_leaf(&self, leaf: &str) -> Option<&SimplicityLeaf> {
        match self.leaf(leaf) {
            Some(Node::Simplicity { program, .. }) => Some(program),
            _ => None,
        }
    }

    pub fn path(&self, name: &str) -> Option<&Path2> {
        self.model.paths.iter().find(|p| p.name == name)
    }

    /// Every way to spend, with what each needs.
    pub fn paths(&self) -> Vec<PathInfo> {
        self.model.paths.iter().map(|p| self.path_info(p)).collect()
    }

    fn path_info(&self, p: &Path2) -> PathInfo {
        let (kind, witness, seq, lock) = match p.leaf.as_deref().and_then(|l| self.leaf(l)) {
            Some(Node::Simplicity { program, .. }) => (
                "simplicity",
                program.witness.iter().map(need).collect(),
                None,
                None,
            ),
            Some(Node::Tapscript { name, items }) => {
                if let Some((key, s, l)) = self.read_tapscript_leaf(name, items) {
                    let witness = key
                        .into_iter()
                        .map(|k| WitnessNeed {
                            name: format!("signature of {k}"),
                            ty: "Signature".into(),
                            source: format!("signature:{k}"),
                        })
                        .collect();
                    ("tapscript", witness, s, l)
                } else {
                    ("unreadable", Vec::new(), None, None)
                }
            }
            _ => ("key", Vec::new(), None, None),
        };
        PathInfo {
            name: p.name.clone(),
            who: p.who.clone(),
            effect: p.effect.clone(),
            kind: kind.into(),
            leaf: p.leaf.clone(),
            witness,
            sequence_param: seq,
            lock_time_param: lock,
        }
    }

    /// Whether the template has a key path (an internal key other than NUMS).
    pub fn has_key_path(&self) -> bool {
        self.model.internal_key != NUMS_KEY
    }

    fn is_pubkey_param(&self, name: &str) -> bool {
        self.model
            .params
            .iter()
            .any(|p| p.name == name && p.ty == "Pubkey" && p.role == "pubkey")
    }

    fn is_sequence_param(&self, name: &str) -> bool {
        self.model
            .params
            .iter()
            .any(|p| p.name == name && p.ty == "u32" && p.role == "sequence")
    }

    fn is_lock_time_param(&self, name: &str) -> bool {
        self.model.params.iter().any(|p| {
            p.name == name
                && p.ty == "u32"
                && matches!(p.role.as_str(), "height" | "time" | "number")
        })
    }

    /// Reads a tapscript leaf as `(signing_key, sequence_param, lock_time_param)`
    /// when it matches one of the exact whole-script forms in [`read_tapscript`]
    /// (with a `Pubkey` parameter of role `pubkey` for the key, a `u32`
    /// parameter of role `sequence` for a relative lock, and a `u32` parameter
    /// of role `height`, `time`, or `number` for a lock time) or a carried
    /// covenant leaf. Returns `None` for any other script.
    pub(crate) fn read_tapscript_leaf(
        &self,
        leaf_name: &str,
        items: &[ScriptItem],
    ) -> Option<(Option<String>, Option<String>, Option<String>)> {
        match read_tapscript(items) {
            Some(ReadableTapscript::Key(k)) if self.is_pubkey_param(k) => {
                Some((Some(k.to_string()), None, None))
            }
            Some(ReadableTapscript::RelativeLockThenKey { sequence, key })
                if self.is_sequence_param(sequence) && self.is_pubkey_param(key) =>
            {
                Some((Some(key.to_string()), Some(sequence.to_string()), None))
            }
            Some(ReadableTapscript::LockTimeThenKey { lock_time, key })
                if self.is_lock_time_param(lock_time) && self.is_pubkey_param(key) =>
            {
                Some((Some(key.to_string()), None, Some(lock_time.to_string())))
            }
            _ => crate::known::tapscript_leaf(self.hash(), leaf_name).and_then(|entry| {
                let key_ok = entry.key.is_none_or(|p| self.is_pubkey_param(p));
                let seq_ok = entry.sequence.is_none_or(|p| self.is_sequence_param(p));
                let lock_ok = entry.lock_time.is_none_or(|p| self.is_lock_time_param(p));
                (key_ok && seq_ok && lock_ok).then(|| {
                    (
                        entry.key.map(str::to_string),
                        entry.sequence.map(str::to_string),
                        entry.lock_time.map(str::to_string),
                    )
                })
            }),
        }
    }
}

fn need(w: &WitnessValue) -> WitnessNeed {
    let source = match w.source.strip_prefix("signature:sig_all_hash:") {
        Some(k) => format!("signature:{k}"),
        None => w.source.clone(),
    };
    WitnessNeed {
        name: w.name.clone(),
        ty: w.ty.clone(),
        source,
    }
}

/// The exact whole-script forms of a tapscript leaf the reader recognises,
/// byte for byte, with `OP_CHECKSIG` (`0xac`) only:
///
/// - `<KEY> OP_CHECKSIG`
/// - `<SEQ> OP_CHECKSEQUENCEVERIFY OP_DROP <KEY> OP_CHECKSIG`
/// - `<LOCK> OP_CHECKLOCKTIMEVERIFY OP_DROP <KEY> OP_CHECKSIG`
///
/// Any other script is unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadableTapscript<'a> {
    /// `<KEY> OP_CHECKSIG`.
    Key(&'a str),
    /// `<SEQ> OP_CHECKSEQUENCEVERIFY OP_DROP <KEY> OP_CHECKSIG`.
    RelativeLockThenKey { sequence: &'a str, key: &'a str },
    /// `<LOCK> OP_CHECKLOCKTIMEVERIFY OP_DROP <KEY> OP_CHECKSIG`.
    LockTimeThenKey { lock_time: &'a str, key: &'a str },
}

/// Recognises a tapscript leaf only as an exact whole-script descriptor item
/// sequence, byte for byte, with `OP_CHECKSIG` (`0xac`) only:
///
/// - `[Push(key), Bytes([0xac])]`
/// - `[Num(seq), Bytes([0xb2, 0x75]), Push(key), Bytes([0xac])]`
/// - `[Num(lock), Bytes([0xb1, 0x75]), Push(key), Bytes([0xac])]`
///
/// Descriptor item boundaries are significant (matching `sequentia-contracts`):
/// split opcode items such as `["b2", "75"]` and any other script return `None`.
pub fn read_tapscript(items: &[ScriptItem]) -> Option<ReadableTapscript<'_>> {
    use ScriptItem::{Bytes, Num, Push};
    match items {
        [Push(key), Bytes(op)] if op.as_slice() == [0xac] => Some(ReadableTapscript::Key(key)),
        [Num(seq), Bytes(lock_op), Push(key), Bytes(sig_op)]
            if lock_op.as_slice() == [0xb2, 0x75] && sig_op.as_slice() == [0xac] =>
        {
            Some(ReadableTapscript::RelativeLockThenKey { sequence: seq, key })
        }
        [Num(lock), Bytes(lock_op), Push(key), Bytes(sig_op)]
            if lock_op.as_slice() == [0xb1, 0x75] && sig_op.as_slice() == [0xac] =>
        {
            Some(ReadableTapscript::LockTimeThenKey {
                lock_time: lock,
                key,
            })
        }
        _ => None,
    }
}

/// The signing key parameter of a readable tapscript leaf, or empty when the
/// script is not one of the exact whole-script forms recognised by
/// [`read_tapscript`].
///
/// This inspects raw script items only (without parameter type/role checks or
/// carried covenant entries); use [`Template::paths`] for the authoritative
/// path classification and witness requirements.
pub fn tapscript_keys(items: &[ScriptItem]) -> Vec<String> {
    match read_tapscript(items) {
        Some(
            ReadableTapscript::Key(k)
            | ReadableTapscript::RelativeLockThenKey { key: k, .. }
            | ReadableTapscript::LockTimeThenKey { key: k, .. },
        ) => vec![k.to_string()],
        None => Vec::new(),
    }
}

/// The `(sequence_param, lock_time_param)` of a readable tapscript leaf, or
/// `(None, None)` when the script is not one of the exact whole-script forms
/// recognised by [`read_tapscript`].
///
/// This inspects raw script items only (without parameter type/role checks or
/// carried covenant entries); use [`Template::paths`] for the authoritative
/// path classification and lock parameters.
pub fn tapscript_locks(items: &[ScriptItem]) -> (Option<String>, Option<String>) {
    match read_tapscript(items) {
        Some(ReadableTapscript::RelativeLockThenKey { sequence, .. }) => {
            (Some(sequence.to_string()), None)
        }
        Some(ReadableTapscript::LockTimeThenKey { lock_time, .. }) => {
            (None, Some(lock_time.to_string()))
        }
        Some(ReadableTapscript::Key(_)) | None => (None, None),
    }
}

/// An instance: a template hash, its values and its chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Instance {
    pub instance: u64,
    pub template_hash: String,
    pub params: BTreeMap<String, String>,
    pub slots: BTreeMap<String, String>,
    /// The chain's genesis hash, display hex; `None` names no chain.
    pub genesis: Option<String>,
}

impl Instance {
    /// Reads an instance record. Unknown fields are refused, as the
    /// descriptor's readers refuse them.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let v = parse_json(text).map_err(Error::Instance)?;
        let obj = v
            .as_object()
            .ok_or_else(|| Error::Instance("an instance is a JSON object".into()))?;
        for k in obj.keys() {
            if !["instance", "template_hash", "params", "slots", "genesis"].contains(&k.as_str()) {
                return Err(Error::Instance(format!("unknown field {k}")));
            }
        }
        let version = v["instance"]
            .as_u64()
            .filter(|n| *n == 1 || *n == 2)
            .ok_or_else(|| Error::Instance("instance is not 1 or 2".into()))?;
        let template_hash = v["template_hash"]
            .as_str()
            .ok_or_else(|| Error::Instance("no template_hash".into()))?
            .to_string();
        let strings = |key: &str| -> Result<BTreeMap<String, String>, Error> {
            match v.get(key) {
                None if key == "slots" => Ok(BTreeMap::new()),
                None => Err(Error::Instance(format!("no {key}"))),
                Some(Value::Object(m)) => m
                    .iter()
                    .map(|(k, x)| {
                        x.as_str()
                            .map(|s| (k.clone(), s.to_string()))
                            .ok_or_else(|| Error::Instance(format!("{key}.{k} is not a string")))
                    })
                    .collect(),
                Some(_) => Err(Error::Instance(format!("{key} is not an object"))),
            }
        };
        if version == 1 && v.get("slots").is_some() {
            return Err(Error::Instance("a version 1 instance has no slots".into()));
        }
        let genesis = match v.get("genesis") {
            Some(Value::String(s)) => {
                unhex(s, 32).map_err(|e| Error::Instance(format!("genesis: {e}")))?;
                Some(s.clone())
            }
            Some(Value::Null) | None => None,
            Some(_) => return Err(Error::Instance("genesis is a hash or null".into())),
        };
        Ok(Instance {
            instance: version,
            template_hash,
            params: strings("params")?,
            slots: strings("slots")?,
            genesis,
        })
    }
}

/// A template and an instance of it: an output recomputed from both.
#[derive(Debug, Clone)]
pub struct Contract {
    pub template: Arc<Template>,
    pub instance: Instance,
    pub derived: TreeDerived,
}

impl Contract {
    /// Recomputes the instance's output from the template. Refuses an
    /// instance of another template, or one of the template's other version.
    pub fn new(template: Arc<Template>, instance: Instance) -> Result<Self, Error> {
        if instance.template_hash != template.hash() {
            return Err(Error::Instance(format!(
                "the instance is of template {}, not {}",
                instance.template_hash,
                template.hash()
            )));
        }
        if instance.instance != template.descriptor.descriptor {
            return Err(Error::Instance(format!(
                "a version {} instance of a version {} descriptor",
                instance.instance, template.descriptor.descriptor
            )));
        }
        let derived = template
            .model
            .derive(&instance.params, &instance.slots)
            .map_err(Error::Instance)?;
        let contract = Contract {
            template,
            instance,
            derived,
        };
        for path in contract.template.paths() {
            if let Some(p) = &path.lock_time_param {
                contract
                    .lock_time_value_checked(p)
                    .map_err(Error::Instance)?;
            }
        }
        Ok(contract)
    }

    /// The same instance with other slot values: its next state.
    pub fn with_slots(&self, slots: BTreeMap<String, String>) -> Result<Self, Error> {
        let mut instance = self.instance.clone();
        instance.slots = slots;
        Contract::new(self.template.clone(), instance)
    }

    pub fn script_pubkey(&self) -> Script {
        Script::from(unhex(&self.derived.script_pubkey, 34).expect("derived"))
    }

    /// The unblinded address on a chain with this bech32 prefix.
    pub fn address(&self, hrp: &str) -> Result<String, Error> {
        sequentia_contracts::descriptor::address(&self.derived.output_key, hrp)
            .ok_or_else(|| Error::Instance(format!("{hrp} is not a bech32 prefix")))
    }

    /// The control block that reveals a leaf.
    pub fn control_block(&self, leaf: &str) -> Result<ControlBlock, Error> {
        let cb = self
            .derived
            .leaves
            .get(leaf)
            .and_then(|l| l.control_block.as_ref())
            .ok_or_else(|| Error::Spend(format!("{leaf} is not a spendable leaf")))?;
        ControlBlock::from_slice(&unhex(cb, cb.len() / 2).expect("derived"))
            .map_err(|e| Error::Spend(format!("control block: {e}")))
    }

    /// A tapscript leaf's script, its parameters in place.
    pub fn leaf_script(&self, leaf: &str) -> Result<Script, Error> {
        let s = self
            .derived
            .leaves
            .get(leaf)
            .and_then(|l| l.script.as_ref())
            .ok_or_else(|| Error::Spend(format!("{leaf} is not a tapscript leaf")))?;
        Ok(Script::from(unhex(s, s.len() / 2).expect("derived")))
    }

    /// A parameter or slot value, as its bytes.
    pub fn value_bytes(&self, name: &str) -> Result<Vec<u8>, Error> {
        let v = self
            .instance
            .params
            .get(name)
            .or_else(|| self.instance.slots.get(name))
            .ok_or_else(|| Error::Spend(format!("no value {name}")))?;
        unhex(v, v.len() / 2).map_err(|e| Error::Spend(format!("{name}: {e}")))
    }

    /// A parameter or slot value of at most 8 bytes, as a number.
    pub fn value_u64(&self, name: &str) -> Result<u64, Error> {
        let b = self.value_bytes(name)?;
        if b.len() > 8 {
            return Err(Error::Spend(format!("{name} is wider than 8 bytes")));
        }
        Ok(b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x)))
    }

    fn lock_time_value_checked(&self, param: &str) -> Result<u32, String> {
        let v = self
            .value_u64(param)
            .map_err(|e| e.to_string())
            .and_then(|n| u32::try_from(n).map_err(|e| e.to_string()))?;
        let role = self
            .template
            .field_param(param)
            .filter(|(_, is_slot)| !is_slot)
            .map(|(p, _)| p.role.as_str());
        match role {
            Some("height") if v >= LOCK_TIME_THRESHOLD => Err(format!(
                "lock-time parameter {param} has role height, so {v} (>= {LOCK_TIME_THRESHOLD}) would execute as a unix time under BIP65"
            )),
            Some("time") if v < LOCK_TIME_THRESHOLD => Err(format!(
                "lock-time parameter {param} has role time, so {v} (< {LOCK_TIME_THRESHOLD}) would execute as a block height under BIP65"
            )),
            Some("height" | "time" | "number") => Ok(v),
            other => Err(format!(
                "lock-time parameter {param} has unsupported role {}",
                other.unwrap_or("unknown")
            )),
        }
    }

    /// Reads a tapscript lock-time parameter (`u32`) and enforces BIP65
    /// role/domain consistency (`height` `< 500_000_000`, `time` `>= 500_000_000`).
    pub(crate) fn lock_time_value(&self, param: &str) -> Result<u32, Error> {
        self.lock_time_value_checked(param).map_err(Error::Spend)
    }

    /// The derivation as the golden vectors write it (version 2 form).
    pub fn derived_json(&self) -> Value {
        let leaves: serde_json::Map<String, Value> = self
            .derived
            .leaves
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::to_value(v).expect("plain")))
            .collect();
        serde_json::json!({
            "leaves": leaves,
            "merkle_root": self.derived.merkle_root,
            "tweak": self.derived.tweak,
            "output_key": self.derived.output_key,
            "output_key_parity": self.derived.output_key_parity,
            "script_pubkey": self.derived.script_pubkey,
        })
    }
}

/// Shows a value by its role: what a wallet prints beside the label.
pub fn show_value(role: &str, hex_value: &str) -> String {
    match role {
        "asset" => {
            // Internal byte order in the template; the RPC and the explorer print the reverse.
            let b = unhex(hex_value, 32).unwrap_or_default();
            let rev: Vec<u8> = b.iter().rev().copied().collect();
            hex(&rev)
        }
        "amount" | "number" | "height" => u128::from_str_radix(hex_value, 16)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| hex_value.into()),
        "time" => u64::from_str_radix(hex_value, 16)
            .map(|v| format!("{v} (unix time)"))
            .unwrap_or_else(|_| hex_value.into()),
        "sequence" => u32::from_str_radix(hex_value, 16)
            .map(show_sequence)
            .unwrap_or_else(|_| hex_value.into()),
        _ => hex_value.into(),
    }
}

/// A BIP68 sequence in words.
pub fn show_sequence(seq: u32) -> String {
    if seq & SEQUENCE_DISABLE_FLAG != 0 {
        return format!("{seq:#010x}: no relative lock");
    }
    let n = seq & 0xffff;
    if seq & SEQUENCE_TIME_FLAG != 0 {
        let secs = u64::from(n) * 512;
        format!("{n} × 512 s = {secs} s ({})", show_duration(secs))
    } else {
        format!("{n} blocks")
    }
}

/// A number of seconds in days, hours and minutes.
pub fn show_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3_600, secs % 3_600 / 60);
    let s = secs % 60;
    match (d, h, m) {
        (0, 0, 0) => format!("{s} s"),
        (0, 0, _) => format!("{m} min {s} s"),
        (0, _, _) => format!("{h} h {m} min"),
        _ => format!("{d} d {h} h {m} min"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(h: &str) -> ScriptItem {
        ScriptItem::Bytes(crate::hex::unhex_any(h).unwrap())
    }
    fn push(name: &str) -> ScriptItem {
        ScriptItem::Push(name.into())
    }
    fn num(name: &str) -> ScriptItem {
        ScriptItem::Num(name.into())
    }

    #[test]
    fn exact_whole_script_forms_are_read() {
        // 1. Key alone: <KEY> OP_CHECKSIG
        let key_only = [push("KEY"), bytes("ac")];
        assert_eq!(
            read_tapscript(&key_only),
            Some(ReadableTapscript::Key("KEY"))
        );
        assert_eq!(tapscript_keys(&key_only), vec!["KEY"]);
        assert_eq!(tapscript_locks(&key_only), (None, None));

        // 2. Relative lock then key: <DELAY> OP_CSV OP_DROP <KEY> OP_CHECKSIG
        let csv_key = [num("DELAY"), bytes("b275"), push("KEY"), bytes("ac")];
        assert_eq!(
            read_tapscript(&csv_key),
            Some(ReadableTapscript::RelativeLockThenKey {
                sequence: "DELAY",
                key: "KEY",
            })
        );
        assert_eq!(tapscript_keys(&csv_key), vec!["KEY"]);
        assert_eq!(tapscript_locks(&csv_key), (Some("DELAY".into()), None));

        // 3. Lock time then key: <CLOSE> OP_CLTV OP_DROP <KEY> OP_CHECKSIG
        let cltv_key = [num("CLOSE"), bytes("b175"), push("KEY"), bytes("ac")];
        assert_eq!(
            read_tapscript(&cltv_key),
            Some(ReadableTapscript::LockTimeThenKey {
                lock_time: "CLOSE",
                key: "KEY",
            })
        );
        assert_eq!(tapscript_keys(&cltv_key), vec!["KEY"]);
        assert_eq!(tapscript_locks(&cltv_key), (None, Some("CLOSE".into())));
    }

    #[test]
    fn look_alike_tapscripts_are_refused() {
        let cases: &[(&str, Vec<ScriptItem>)] = &[
            // Issue #97 look-alike: <KEY> OP_CHECKSIG OP_DROP OP_1
            (
                "checksig_drop_true_single_item",
                vec![push("KEY"), bytes("ac7551")],
            ),
            (
                "checksig_drop_true_split_items",
                vec![push("KEY"), bytes("ac"), bytes("7551")],
            ),
            // Trailing opcodes on lock forms
            (
                "csv_key_trailing_in_sig",
                vec![num("DELAY"), bytes("b275"), push("KEY"), bytes("ac7551")],
            ),
            (
                "cltv_key_trailing_in_sig",
                vec![num("CLOSE"), bytes("b175"), push("KEY"), bytes("ac7551")],
            ),
            (
                "csv_key_trailing_item",
                vec![
                    num("DELAY"),
                    bytes("b275"),
                    push("KEY"),
                    bytes("ac"),
                    bytes("51"),
                ],
            ),
            (
                "cltv_key_trailing_item",
                vec![
                    num("CLOSE"),
                    bytes("b175"),
                    push("KEY"),
                    bytes("ac"),
                    bytes("51"),
                ],
            ),
            // Non-OP_CHECKSIG signature opcodes
            ("checksigverify_only", vec![push("KEY"), bytes("ad")]),
            ("checksigverify_true", vec![push("KEY"), bytes("ad51")]),
            ("checksigadd_only", vec![push("KEY"), bytes("ba")]),
            ("checksigadd_true", vec![push("KEY"), bytes("ba51")]),
            (
                "csv_checksigverify",
                vec![num("DELAY"), bytes("b275"), push("KEY"), bytes("ad")],
            ),
            (
                "cltv_checksigverify",
                vec![num("CLOSE"), bytes("b175"), push("KEY"), bytes("ad")],
            ),
            (
                "csv_checksigadd",
                vec![num("DELAY"), bytes("b275"), push("KEY"), bytes("ba")],
            ),
            (
                "cltv_checksigadd",
                vec![num("CLOSE"), bytes("b175"), push("KEY"), bytes("ba")],
            ),
            // Multi-key scripts
            (
                "two_keys_verify_sig",
                vec![push("A"), bytes("ad"), push("B"), bytes("ac")],
            ),
            (
                "two_keys_sig_sig",
                vec![push("A"), bytes("ac"), push("B"), bytes("ac")],
            ),
            // Lock look-alikes & trailing/missing opcodes
            (
                "csv_extra_byte",
                vec![num("DELAY"), bytes("b27551"), push("KEY"), bytes("ac")],
            ),
            (
                "cltv_extra_byte",
                vec![num("CLOSE"), bytes("b17551"), push("KEY"), bytes("ac")],
            ),
            (
                "csv_missing_drop",
                vec![num("DELAY"), bytes("b2"), push("KEY"), bytes("ac")],
            ),
            (
                "cltv_missing_drop",
                vec![num("CLOSE"), bytes("b1"), push("KEY"), bytes("ac")],
            ),
            (
                "csv_split_drop",
                vec![
                    num("DELAY"),
                    bytes("b2"),
                    bytes("75"),
                    push("KEY"),
                    bytes("ac"),
                ],
            ),
            (
                "cltv_split_drop",
                vec![
                    num("CLOSE"),
                    bytes("b1"),
                    bytes("75"),
                    push("KEY"),
                    bytes("ac"),
                ],
            ),
            ("csv_without_key", vec![num("DELAY"), bytes("b275")]),
            ("cltv_without_key", vec![num("CLOSE"), bytes("b175")]),
            ("csv_then_true", vec![num("DELAY"), bytes("b27551")]),
            ("cltv_then_true", vec![num("CLOSE"), bytes("b17551")]),
            (
                "both_csv_and_cltv",
                vec![
                    num("DELAY"),
                    bytes("b275"),
                    num("CLOSE"),
                    bytes("b175"),
                    push("KEY"),
                    bytes("ac"),
                ],
            ),
            // Prefix / conditional opcodes
            (
                "prefix_opcode_key",
                vec![bytes("51"), push("KEY"), bytes("ac")],
            ),
            (
                "prefix_opcode_csv_key",
                vec![
                    bytes("51"),
                    num("DELAY"),
                    bytes("b275"),
                    push("KEY"),
                    bytes("ac"),
                ],
            ),
            (
                "if_else_bypass",
                vec![bytes("63"), push("KEY"), bytes("ac"), bytes("675168")],
            ),
            // Wrong item encoding (Push vs Num)
            (
                "push_instead_of_num_csv",
                vec![push("DELAY"), bytes("b275"), push("KEY"), bytes("ac")],
            ),
            (
                "push_instead_of_num_cltv",
                vec![push("CLOSE"), bytes("b175"), push("KEY"), bytes("ac")],
            ),
            ("num_instead_of_push_key", vec![num("KEY"), bytes("ac")]),
            // Empty / degenerate
            ("empty_script", vec![]),
            (
                "empty_opcode_bytes",
                vec![push("KEY"), ScriptItem::Bytes(vec![])],
            ),
            (
                "trailing_empty_bytes",
                vec![push("KEY"), bytes("ac"), ScriptItem::Bytes(vec![])],
            ),
            ("true_only", vec![bytes("51")]),
        ];

        for (label, items) in cases {
            assert_eq!(
                read_tapscript(items),
                None,
                "{label}: read_tapscript unexpectedly matched"
            );
            assert!(
                tapscript_keys(items).is_empty(),
                "{label}: tapscript_keys unexpectedly read {:?}",
                tapscript_keys(items)
            );
            assert_eq!(
                tapscript_locks(items),
                (None, None),
                "{label}: tapscript_locks unexpectedly read {:?}",
                tapscript_locks(items)
            );
        }
    }

    #[test]
    fn carried_templates_report_expected_tapscript_paths() {
        let check = |hash: &str,
                     path_name: &str,
                     key: Option<&str>,
                     seq: Option<&str>,
                     lock: Option<&str>| {
            let t = crate::known(hash).unwrap().template().unwrap();
            let p = t
                .paths()
                .into_iter()
                .find(|p| p.name == path_name)
                .unwrap_or_else(|| panic!("missing path {path_name}"));
            assert_eq!(p.kind, "tapscript", "{hash} {path_name}");
            let expected_witness: Vec<WitnessNeed> = key
                .into_iter()
                .map(|k| WitnessNeed {
                    name: format!("signature of {k}"),
                    ty: "Signature".into(),
                    source: format!("signature:{k}"),
                })
                .collect();
            assert_eq!(p.witness, expected_witness, "{hash} {path_name}");
            assert_eq!(p.sequence_param.as_deref(), seq, "{hash} {path_name}");
            assert_eq!(p.lock_time_param.as_deref(), lock, "{hash} {path_name}");
        };

        // Exact-form leaves in carried templates
        check(
            crate::known::ONE_KEY_EXIT,
            "exit",
            Some("EXIT_KEY"),
            Some("EXIT_DELAY"),
            None,
        );
        check(
            crate::known::FAUCET_DRIP,
            "recover",
            Some("TREASURY_KEY"),
            Some("RECOVERY_DELAY"),
            None,
        );
        check(
            crate::known::CAPPED_SALE,
            "reclaim",
            Some("PROJECT_KEY"),
            None,
            Some("CLOSE"),
        );

        // Carried covenant tapscript leaves (keyed by exact template hash)
        check(
            crate::known::SUBSCRIPTION_ESCROW,
            "release",
            Some("ISSUER_KEY"),
            None,
            Some("CLOSE"),
        );
        check(
            crate::known::SUBSCRIPTION_ESCROW,
            "cancel",
            Some("ISSUER_KEY"),
            None,
            None,
        );
        check(
            crate::known::SUBSCRIPTION_ESCROW,
            "refund",
            None,
            None,
            Some("DEADLINE"),
        );

        // The generic script reader does NOT read subscription-escrow's covenant leaves.
        let esc = crate::known(crate::known::SUBSCRIPTION_ESCROW)
            .unwrap()
            .template()
            .unwrap();
        for leaf_name in ["release", "cancel", "refund"] {
            let Some(Node::Tapscript { items, .. }) = esc.leaf(leaf_name) else {
                panic!("missing tapscript leaf {leaf_name}");
            };
            assert_eq!(read_tapscript(items), None, "escrow {leaf_name}");
            assert!(tapscript_keys(items).is_empty(), "escrow {leaf_name}");
            assert_eq!(tapscript_locks(items), (None, None), "escrow {leaf_name}");
        }

        // Every entry in KNOWN_TAPSCRIPT_LEAVES points to a real carried tapscript leaf.
        for entry in crate::known::KNOWN_TAPSCRIPT_LEAVES {
            let t = crate::known(entry.template)
                .unwrap_or_else(|| panic!("unknown template hash {}", entry.template))
                .template()
                .unwrap();
            assert!(
                matches!(t.leaf(entry.leaf), Some(Node::Tapscript { .. })),
                "{}: {} is not a tapscript leaf",
                entry.template,
                entry.leaf
            );
            if let Some(k) = entry.key {
                assert!(
                    t.is_pubkey_param(k),
                    "{}: {k} is not a Pubkey/pubkey param",
                    entry.template
                );
            }
            if let Some(s) = entry.sequence {
                assert!(
                    t.is_sequence_param(s),
                    "{}: {s} is not a u32/sequence param",
                    entry.template
                );
            }
            if let Some(l) = entry.lock_time {
                assert!(
                    t.is_lock_time_param(l),
                    "{}: {l} is not a u32 lock-time param",
                    entry.template
                );
            }
        }
    }
}
