/// Largest offset we will ever emit (`i64::MAX`), so SQL never overflows.
const MAX_OFFSET: u64 = u64::MAX >> 1;

/// A request for one page of results. Pages are 1-based.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
	page: u64,
	per_page: u64,
	order_by: Option<String>,
	descending: bool,
}

impl PageRequest {
	pub const DEFAULT_PER_PAGE: u64 = 50;
	/// Hard cap, so a client cannot request an entire table in one call.
	pub const MAX_PER_PAGE: u64 = 1000;

	/// `page` below 1 becomes 1; `per_page` is clamped to `1..=MAX_PER_PAGE`.
	#[must_use]
	pub fn new(page: u64, per_page: u64) -> Self {
		Self {
			page: page.max(1),
			per_page: per_page.clamp(1, Self::MAX_PER_PAGE),
			order_by: None,
			descending: false,
		}
	}

	/// Sort by a column. The store rejects names that aren't real columns.
	#[must_use]
	pub fn order_by(mut self, column: impl Into<String>, descending: bool) -> Self {
		self.order_by = Some(column.into());
		self.descending = descending;
		self
	}

	#[must_use]
	pub fn page(&self) -> u64 {
		self.page
	}
	#[must_use]
	pub fn per_page(&self) -> u64 {
		self.per_page
	}
	#[must_use]
	pub fn offset(&self) -> u64 {
		(self.page - 1)
			.saturating_mul(self.per_page)
			.min(MAX_OFFSET)
	}
	#[must_use]
	pub fn order(&self) -> Option<(&str, bool)> {
		self.order_by.as_deref().map(|c| (c, self.descending))
	}
}

impl Default for PageRequest {
	fn default() -> Self {
		Self::new(1, Self::DEFAULT_PER_PAGE)
	}
}

/// One page of results plus the total row count.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Page<T> {
	pub items: Vec<T>,
	pub total: u64,
	pub page: u64,
	pub per_page: u64,
}

impl<T> Page<T> {
	#[must_use]
	pub fn new(items: Vec<T>, total: u64, request: &PageRequest) -> Self {
		Self {
			items,
			total,
			page: request.page(),
			per_page: request.per_page(),
		}
	}

	#[must_use]
	pub fn total_pages(&self) -> u64 {
		self.total.div_ceil(self.per_page)
	}
}
