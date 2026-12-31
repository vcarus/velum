#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Comment- and order-preserving Concrete Syntax Tree (CST) parser and writer for Surge-grammar
//! Velum profiles, including native `bauta`, `mtproto-listen`, and `import-surge` conversion
//! (V001).

/// Placeholder CST document container expanded in Milestone 1.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProfileDocument {
    /// Raw profile source text preserved verbatim across untouched lines.
    pub source: String,
}
