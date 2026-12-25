use std::panic::resume_unwind;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::spawn_blocking;

use crate::core::abstractions::security::PasswordHasher;

/// Why [`HashingPool`] gave no result.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HashingError {
	/// The queue is full. Nothing was computed.
	Busy,
	Failed(String),
}

/// A place in the queue of a [`HashingPool`], given back when dropped.
#[derive(Debug)]
pub(super) struct Place(#[allow(dead_code, reason = "held until dropped")] OwnedSemaphorePermit);

/// Runs a password hasher on Tokio's blocking threads, a limited number of calls at a time.
///
/// Clones share the limit.
#[derive(Debug, Clone)]
pub(super) struct HashingPool<H> {
	hasher: H,
	permits: Arc<Semaphore>,
	/// One for each call that runs or waits.
	places: Arc<Semaphore>,
}

impl<H> HashingPool<H> {
	pub(super) fn new(hasher: H, max_concurrent: usize, max_waiting: usize) -> Self {
		let permits = max_concurrent.clamp(1, Semaphore::MAX_PERMITS);
		let places = permits
			.saturating_add(max_waiting)
			.min(Semaphore::MAX_PERMITS);
		Self {
			hasher,
			permits: Arc::new(Semaphore::new(permits)),
			places: Arc::new(Semaphore::new(places)),
		}
	}

	pub(super) fn hasher(&self) -> &H {
		&self.hasher
	}
}

impl<H: PasswordHasher + Clone + 'static> HashingPool<H> {
	/// Takes a place in the queue, or fails at once if there is none.
	pub(super) fn enter(&self) -> Result<Place, HashingError> {
		let place = Arc::clone(&self.places).try_acquire_owned();
		place.map(Place).map_err(|_| HashingError::Busy)
	}

	/// Takes a place in the queue and runs `work` when its turn comes.
	pub(super) async fn run<T: Send + 'static>(
		&self,
		work: impl FnOnce(&H) -> Result<T, String> + Send + 'static,
	) -> Result<T, HashingError> {
		self.run_at(self.enter()?, work).await
	}

	/// Waits until it is the turn of `place`, then runs `work` where it does not hold up other tasks.
	///
	/// Dropping the future gives up a place in the queue. Work that has started cannot be stopped:
	/// it runs to the end and keeps its place until then, so abandoned requests count too.
	pub(super) async fn run_at<T: Send + 'static>(
		&self,
		place: Place,
		work: impl FnOnce(&H) -> Result<T, String> + Send + 'static,
	) -> Result<T, HashingError> {
		let permit = Arc::clone(&self.permits).acquire_owned().await;
		let permit = permit.map_err(|error| HashingError::Failed(error.to_string()))?;
		let hasher = self.hasher.clone();
		let job = move || {
			let _occupied = (permit, place);
			work(&hasher).map_err(HashingError::Failed)
		};
		if Handle::try_current().is_err() {
			// A store without SQLx may run on another runtime, which has no such threads.
			return job();
		}
		match spawn_blocking(job).await {
			Ok(result) => result,
			Err(error) => match error.try_into_panic() {
				Ok(panic) => resume_unwind(panic),
				Err(error) => Err(HashingError::Failed(error.to_string())),
			},
		}
	}
}

#[cfg(test)]
mod tests {
	use std::future::Future;
	use std::panic::AssertUnwindSafe;
	use std::pin::pin;
	use std::task::{Context, Poll, Waker};

	use super::{HashingError, HashingPool};
	use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};

	#[derive(Clone)]
	struct Plain;

	impl PasswordHasher for Plain {
		fn hash_password(&self, password: &str) -> Result<String, String> {
			Ok(password.to_owned())
		}

		fn verify_password(&self, _: &str, _: &str) -> Result<PasswordVerificationResult, String> {
			Err("not used".to_owned())
		}
	}

	#[test]
	fn works_without_a_tokio_runtime() {
		let pool = HashingPool::new(Plain, 1, 0);
		for _ in 0..2 {
			let mut hash = pin!(pool.run(|hasher| hasher.hash_password("a")));
			let result = hash.as_mut().poll(&mut Context::from_waker(Waker::noop()));
			assert_eq!(result, Poll::Ready(Ok("a".to_owned())));
		}
	}

	#[tokio::test]
	async fn a_panic_reaches_the_caller_and_frees_the_place() {
		let pool = HashingPool::new(Plain, 1, 0);
		let task = tokio::spawn({
			let pool = pool.clone();
			async move { pool.run::<()>(|_| panic!("broken hasher")).await }
		});
		let panic = task.await.unwrap_err().into_panic();
		let message = AssertUnwindSafe(&panic).downcast_ref::<&str>().copied();
		assert_eq!(message, Some("broken hasher"));
		let hash = pool.run(|hasher| hasher.hash_password("a")).await;
		assert_eq!(hash, Ok("a".to_owned()));
	}

	#[tokio::test]
	async fn zero_and_huge_limits_work() {
		for limit in [0, usize::MAX] {
			let pool = HashingPool::new(Plain, limit, limit);
			let hash = pool.run(|hasher| hasher.hash_password("a")).await;
			assert_eq!(hash, Ok("a".to_owned()));
		}
	}

	#[tokio::test]
	async fn a_full_queue_fails_at_once_and_a_dropped_place_is_free_again() {
		let pool = HashingPool::new(Plain, 1, 1);
		let first = pool.enter().unwrap();
		let second = pool.clone().enter().unwrap();
		assert_eq!(pool.enter().unwrap_err(), HashingError::Busy);
		drop(second);
		let hash = pool.run(|hasher| hasher.hash_password("a")).await;
		assert_eq!(hash, Ok("a".to_owned()));
		let hash = pool.run_at(first, |hasher| hasher.hash_password("b")).await;
		assert_eq!(hash, Ok("b".to_owned()));
		let places = [pool.enter(), pool.enter()];
		assert!(places.iter().all(Result::is_ok));
	}
}
