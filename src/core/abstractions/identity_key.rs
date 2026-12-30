use std::fmt::{Debug, Display};
use std::str::FromStr;

/// What a key needs so that a store can use it.
pub trait IdentityKey:
	Clone + Debug + Display + FromStr + PartialEq + Eq + Send + Sync + 'static
{
}

impl<T> IdentityKey for T where
	T: Clone + Debug + Display + FromStr + PartialEq + Eq + Send + Sync + 'static
{
}
