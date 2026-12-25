//! Error types for the RustOS AST mutation anchor engine.

use std::fmt;

/// Error returned while reading, lexing, parsing, or resolving an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstError {
    /// Failed to read a source file from disk.
    Io { path: String, message: String },
    /// Failed to tokenize Rust source or selector tokens.
    Lex { offset: usize, message: String },
    /// Failed to parse Rust source with `syn`.
    Parse { message: String },
    /// Invalid selector syntax or arguments.
    InvalidSelector { message: String },
    /// Selector could not resolve uniquely to a span in the source file.
    Resolve { message: String },
    /// Legacy anchor could not be located or mapped cleanly to a token span.
    Infer { message: String },
}

impl fmt::Display for AstError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "io error reading {path}: {message}"),
            Self::Lex { offset, message } => write!(f, "lex error at byte {offset}: {message}"),
            Self::Parse { message } => write!(f, "parse error: {message}"),
            Self::InvalidSelector { message } => write!(f, "invalid selector: {message}"),
            Self::Resolve { message } => write!(f, "{message}"),
            Self::Infer { message } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for AstError {}
