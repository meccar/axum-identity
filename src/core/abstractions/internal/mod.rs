//! For the crate alone. What is in here is `pub(crate)`, except the old paths at the end.

mod authorized_session;

pub(crate) use authorized_session::find_in_three_queries;

// The paths of 0.1.0-rc.1. The crate itself takes them from `public`.
pub use super::public::{Page, PageRequest};
