use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_claim_manager::TUserClaimManager;
use crate::core::abstractions::user_claim_store::UserClaimStore;
use crate::core::entities::UserClaim;

/// Adds, lists and removes the claims of a user.
#[derive(Debug, Clone)]
pub struct UserClaimManager<TId: IdentityId, TStore> {
	store: TStore,
	_marker: std::marker::PhantomData<TId>,
}

impl<TId: IdentityId, TStore> UserClaimManager<TId, TStore>
where
	TStore: UserClaimStore<TId>,
{
	pub fn new(store: TStore) -> Self {
		Self {
			store,
			_marker: std::marker::PhantomData,
		}
	}

	pub fn store(&self) -> &TStore {
		&self.store
	}
}

impl<TId, TStore> TUserClaimManager<TId> for UserClaimManager<TId, TStore>
where
	TId: IdentityId,
	TStore: UserClaimStore<TId>,
{
	type Error = <TStore as Repository<UserClaim<TId>>>::Error;

	async fn add_claim(&self, claim: &UserClaim<TId>) -> Result<(), Self::Error> {
		self.store.add_claim(claim).await
	}

	async fn get_claims(&self, user_id: &TId) -> Result<Vec<UserClaim<TId>>, Self::Error> {
		self.store.get_claims(user_id).await
	}

	async fn remove_claim(&self, user_id: &TId, claim_id: &TId) -> Result<bool, Self::Error> {
		self.store.remove_claim(user_id, claim_id).await
	}

	async fn remove_claims(&self, user_id: &TId) -> Result<usize, Self::Error> {
		self.store.remove_claims(user_id).await
	}
}
