//! Crate-level error type.
//!
//! Each module that can fail defines its own error enum; this enum
//! aggregates them so callers who don't care which stage failed can
//! hold a single `sigma_harness::Error`. The `#[from]` attribute
//! generates the `From` impl, which is what lets `?` convert a module
//! error into the crate error automatically.

use thiserror::Error;

use crate::condition::ConditionError;
use crate::generate::GenerationError;
use crate::parse::ParseError;
use crate::runner::RunnerError;

/// Any error the harness can produce.
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Condition(#[from] ConditionError),

    #[error(transparent)]
    Parse(#[from] ParseError),

    #[error(transparent)]
    Generation(#[from] GenerationError),

    #[error(transparent)]
    Runner(#[from] RunnerError),
}
