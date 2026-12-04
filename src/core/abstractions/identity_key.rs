use std::fmt::{Debug, Display};
use std::str::FromStr;

pub trait IdentityKey:
	Clone + Debug + Display + FromStr + PartialEq + Eq + Send + Sync + 'static
{
}

impl<T> IdentityKey for T where
	T: Clone + Debug + Display + FromStr + PartialEq + Eq + Send + Sync + 'static
{
}
