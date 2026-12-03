use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::user_claim_store::UserClaimStore;
use crate::core::entities::UserClaim;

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

	pub async fn add_claim(
		&self,
		claim: &UserClaim<TId>,
	) -> Result<(), <TStore as Repository<UserClaim<TId>>>::Error> {
		self.store.add_claim(claim).await
	}

	pub async fn get_claims(
		&self,
		user_id: &TId,
	) -> Result<Vec<UserClaim<TId>>, <TStore as Repository<UserClaim<TId>>>::Error> {
		self.store.get_claims(user_id).await
	}

	pub async fn remove_claim(
		&self,
		claim_id: &TId,
	) -> Result<bool, <TStore as Repository<UserClaim<TId>>>::Error> {
		self.store.remove_claim(claim_id).await
	}

	pub async fn remove_claims(
		&self,
		user_id: &TId,
	) -> Result<usize, <TStore as Repository<UserClaim<TId>>>::Error> {
		self.store.remove_claims(user_id).await
	}
}
