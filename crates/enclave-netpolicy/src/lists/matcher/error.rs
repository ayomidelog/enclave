use super::*;

/// A matching failure that fails the build (operator-visible at
/// feed-compile time), never a silent widening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    TooManyCategories(usize),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyCategories(count) => write!(
                f,
                "list has {count} categories, at most {MAX_CATEGORIES} fit a mask"
            ),
        }
    }
}

impl std::error::Error for BuildError {}
