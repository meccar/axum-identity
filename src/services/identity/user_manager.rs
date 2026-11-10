use std::marker::PhantomData;

use crate::core::traits::user_store::UserStore;

pub trait PasswordHasher: Send + Sync {
    fn hash_password(&self, password: &str) -> Result<String, String>;
    fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String>;
}

#[derive(Debug, Clone, Default)]
pub struct BcryptPasswordHasher;

impl PasswordHasher for BcryptPasswordHasher {
    fn hash_password(&self, password: &str) -> Result<String, String> {
        bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|error| error.to_string())
    }

    fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, String> {
        bcrypt::verify(password, password_hash).map_err(|error| error.to_string())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError<E> {
    #[error("password hashing failed: {0}")]
    PasswordHash(String),
    #[error("identity store error: {0}")]
    Store(E),
}

#[derive(Debug, Clone)]
pub struct UserManager<TDb, TUser, TStore, H = BcryptPasswordHasher> {
    db: TDb,
    store: TStore,
    hasher: H,
    _marker: PhantomData<TUser>,
}

impl<TDb, TUser, TStore, H> UserManager<TDb, TUser, TStore, H>
where
    TStore: UserStore<TDb, TUser>,
    H: PasswordHasher + Clone,
{
    pub fn new(db: TDb, store: TStore) -> Self
    where
        H: Default,
    {
        Self::with_hasher(db, store, H::default())
    }

    pub fn with_hasher(db: TDb, store: TStore, hasher: H) -> Self {
        Self {
            db,
            store,
            hasher,
            _marker: PhantomData,
        }
    }

    pub async fn create_async(&self, user: &TUser, password: &str) -> Result<(), IdentityError<TStore::Error>> {
        let password_hash = self
            .hasher
            .hash_password(password)
            .map_err(IdentityError::PasswordHash)?;

        TStore::create(&self.db, user, &password_hash)
            .await
            .map_err(IdentityError::Store)?;

        Ok(())
    }

    pub async fn find_by_email_async(
        &self,
        email: &str,
    ) -> Result<Option<TUser>, IdentityError<TStore::Error>> {
        TStore::find_by_email(&self.db, email)
            .await
            .map_err(IdentityError::Store)
    }

    pub async fn verify_password_async(
        &self,
        password: &str,
        password_hash: &str,
    ) -> Result<bool, IdentityError<TStore::Error>> {
        self.hasher
            .verify_password(password, password_hash)
            .map_err(IdentityError::PasswordHash)
    }
}

#[derive(Debug, Clone)]
pub struct IdentityState<TDb, TUser, TStore, H = BcryptPasswordHasher> {
    manager: UserManager<TDb, TUser, TStore, H>,
    _marker: PhantomData<TUser>,
}

impl<TDb, TUser, TStore, H> IdentityState<TDb, TUser, TStore, H>
where
    TStore: UserStore<TDb, TUser>,
    H: PasswordHasher + Clone,
{
    pub fn new(manager: UserManager<TDb, TUser, TStore, H>) -> Self {
        Self {
            manager,
            _marker: PhantomData,
        }
    }

    pub fn manager(&self) -> &UserManager<TDb, TUser, TStore, H> {
        &self.manager
    }
}
