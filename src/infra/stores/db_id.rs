use crate::core::abstractions::identity_id::IdentityId;
use sqlx::{Database, Decode, Encode, Type};

pub trait DbId<DB: Database>:
	IdentityId + Type<DB> + for<'q> Encode<'q, DB> + for<'r> Decode<'r, DB>
{
}

impl<T, DB: Database> DbId<DB> for T where
	T: IdentityId + Type<DB> + for<'q> Encode<'q, DB> + for<'r> Decode<'r, DB>
{
}
