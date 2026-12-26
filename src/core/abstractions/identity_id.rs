use serde::{Serialize, de::DeserializeOwned};
use std::{
	fmt::{Debug, Display},
	hash::Hash,
};

pub trait IdentityId:
	Clone
	+ Debug
	+ Display
	+ PartialEq
	+ Eq
	+ Hash
	+ Send
	+ Sync
	+ Unpin
	+ 'static
	+ Serialize
	+ DeserializeOwned
{
	/// Returns an ID that has never been used. A refused sign-in also uses one that belongs to nobody.
	fn generate() -> Self;
}

impl IdentityId for String {
	fn generate() -> Self {
		ulid::Ulid::generate().to_string()
	}
}

impl IdentityId for uuid::Uuid {
	fn generate() -> Self {
		uuid::Uuid::new_v4()
	}
}
