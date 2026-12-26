use serde::{Serialize, de::DeserializeOwned};
use std::{
	fmt::{Debug, Display},
	hash::Hash,
};

/// The type of all IDs. `String` is one, with ULIDs.
///
/// The columns are text, so another type has to be stored as text too: its `sqlx::Type`, `Encode`
/// and `Decode` pass on to those of `String`, and its `Display` gives the same text, of at most 36
/// characters. The README has an example. Do not use `#[sqlx(transparent)]` on a UUID or a number:
/// that compiles, but the databases store or refuse it as another type.
///
/// `uuid::Uuid` itself is not an ID for this reason:
///
/// ```compile_fail
/// use axum_identity::core::abstractions::identity_id::IdentityId;
/// fn is_id<T: IdentityId>() {}
/// is_id::<uuid::Uuid>();
/// ```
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
