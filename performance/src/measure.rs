//! Counts, times and prints. Everything is measured in this process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static STATEMENTS: AtomicU64 = AtomicU64::new(0);

struct Counting;

fn allocated(size: usize) {
	ALLOCATIONS.fetch_add(1, Relaxed);
	BYTES.fetch_add(size as u64, Relaxed);
	PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed);
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
	unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
		allocated(layout.size());
		unsafe { System.alloc(layout) }
	}
	unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
		allocated(layout.size());
		unsafe { System.alloc_zeroed(layout) }
	}
	unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
		LIVE.fetch_sub(layout.size(), Relaxed);
		unsafe { System.dealloc(pointer, layout) }
	}
	unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
		LIVE.fetch_sub(layout.size(), Relaxed);
		allocated(size);
		unsafe { System.realloc(pointer, layout, size) }
	}
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Counts the statements that SQLx reports. Off while times are taken.
struct Statements;

impl log::Log for Statements {
	fn enabled(&self, _: &log::Metadata<'_>) -> bool {
		true
	}
	fn log(&self, record: &log::Record<'_>) {
		if record.target() == "sqlx::query" {
			STATEMENTS.fetch_add(1, Relaxed);
		}
	}
	fn flush(&self) {}
}

pub(crate) struct Settings {
	pub(crate) seconds: f64,
	pub(crate) rounds: usize,
	pub(crate) filter: Vec<String>,
	pub(crate) label: String,
	/// `HashingOptions::max_concurrent`.
	pub(crate) hashes: Option<usize>,
	pub(crate) connections: u32,
	/// Turns `PoolOptions::test_before_acquire` off.
	pub(crate) no_ping: bool,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

pub(crate) fn start(settings: Settings) {
	log::set_logger(&Statements).expect("the only logger");
	println!(
		"label\tdatabase\tworkload\tconcurrency\tops/s\tp50_us\tp95_us\tp99_us\tstatements\tallocations\tbytes\tcpu_us\tpeak_heap_mib\terrors"
	);
	SETTINGS.set(settings).ok().expect("started once");
}

pub(crate) fn settings() -> &'static Settings {
	SETTINGS.get().expect("started")
}

pub(crate) fn wanted(workload: &str) -> bool {
	let filter = &settings().filter;
	filter.is_empty() || filter.iter().any(|part| workload.contains(part.as_str()))
}

pub(crate) fn cpu_time() -> Duration {
	let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
	// SAFETY: `getrusage` fills in the whole struct when it returns 0.
	let usage = unsafe {
		assert_eq!(libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()), 0);
		usage.assume_init()
	};
	let time = |t: libc::timeval| {
		Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
	};
	time(usage.ru_utime) + time(usage.ru_stime)
}

/// The heap in use now, from which the next peak counts.
pub(crate) fn reset_peak() -> usize {
	let live = LIVE.load(Relaxed);
	PEAK.store(live, Relaxed);
	live
}

pub(crate) fn peak() -> usize {
	PEAK.load(Relaxed)
}

pub(crate) fn percentile(sorted: &[Duration], percent: f64) -> f64 {
	if sorted.is_empty() {
		return 0.0;
	}
	let index = ((sorted.len() - 1) as f64 * percent / 100.0).round() as usize;
	sorted[index].as_secs_f64() * 1e6
}

/// Runs `work(worker, n)` in `concurrency` tasks at once, and prints the round with the median
/// throughput. `work` says whether it did what it should.
pub(crate) async fn run<F>(
	database: &str,
	workload: &str,
	concurrency: usize,
	work: impl Fn(usize, usize) -> F + Clone + Send + Sync + 'static,
) where
	F: Future<Output = bool> + Send,
{
	if !wanted(workload) {
		return;
	}
	let settings = settings();
	// Warm-up: connections, prepared statements, allocator.
	round(concurrency, settings.seconds / 5.0, work.clone()).await;
	STATEMENTS.store(0, Relaxed);
	log::set_max_level(log::LevelFilter::Trace);
	assert!(work(0, 0).await, "{workload} fails");
	log::set_max_level(log::LevelFilter::Off);
	let statements = STATEMENTS.load(Relaxed);
	let mut rounds = Vec::new();
	for _ in 0..settings.rounds {
		rounds.push(round(concurrency, settings.seconds, work.clone()).await);
	}
	rounds.sort_by(|a, b| a.throughput.total_cmp(&b.throughput));
	let median = &rounds[rounds.len() / 2];
	let at = |percent| percentile(&median.latencies, percent);
	println!(
		"{}\t{database}\t{workload}\t{concurrency}\t{:.0}\t{:.1}\t{:.1}\t{:.1}\t{statements}\t{:.0}\t{:.0}\t{:.1}\t{:.1}\t{}",
		settings.label,
		median.throughput,
		at(50.0),
		at(95.0),
		at(99.0),
		median.allocations,
		median.bytes,
		median.cpu_us,
		median.peak_mib,
		median.errors,
	);
}

struct Round {
	throughput: f64,
	latencies: Vec<Duration>,
	allocations: f64,
	bytes: f64,
	cpu_us: f64,
	peak_mib: f64,
	errors: usize,
}

async fn round<F>(
	concurrency: usize,
	seconds: f64,
	work: impl Fn(usize, usize) -> F + Clone + Send + Sync + 'static,
) -> Round
where
	F: Future<Output = bool> + Send,
{
	let next = Arc::new(AtomicUsize::new(0));
	let live = reset_peak();
	let cpu = cpu_time();
	let start = Instant::now();
	let end = start + Duration::from_secs_f64(seconds);
	let tasks: Vec<_> = (0..concurrency)
		.map(|worker| {
			let (work, next) = (work.clone(), next.clone());
			tokio::spawn(async move {
				// Large enough to hardly ever grow while something is measured.
				let mut latencies = Vec::with_capacity(1 << 16);
				let (mut errors, mut allocations, mut bytes) = (0, 0, 0);
				while Instant::now() < end {
					let n = next.fetch_add(1, Relaxed);
					let before = (ALLOCATIONS.load(Relaxed), BYTES.load(Relaxed));
					let begin = Instant::now();
					errors += usize::from(!work(worker, n).await);
					latencies.push(begin.elapsed());
					allocations += ALLOCATIONS.load(Relaxed) - before.0;
					bytes += BYTES.load(Relaxed) - before.1;
				}
				(latencies, errors, allocations, bytes)
			})
		})
		.collect();
	let (mut latencies, mut errors, mut allocations, mut bytes) = (Vec::new(), 0, 0, 0);
	for task in tasks {
		let result = task.await.expect("the workload panicked");
		latencies.extend(result.0);
		errors += result.1;
		allocations += result.2;
		bytes += result.3;
	}
	let elapsed = start.elapsed().as_secs_f64();
	let cpu = (cpu_time() - cpu).as_secs_f64();
	let count = latencies.len() as f64;
	latencies.sort_unstable();
	Round {
		throughput: count / elapsed,
		latencies,
		// Tasks that overlap count each other's.
		allocations: allocations as f64 / count / concurrency as f64,
		bytes: bytes as f64 / count / concurrency as f64,
		cpu_us: cpu * 1e6 / count,
		peak_mib: (peak() - live) as f64 / 1048576.0,
		errors,
	}
}

/// Times something without a database or a wait, on one thread.
pub(crate) fn run_sync<T>(workload: &str, mut work: impl FnMut() -> T) {
	if !wanted(workload) {
		return;
	}
	let settings = settings();
	let mut batch = 1_u32;
	let mut time = |count: u32| {
		let begin = Instant::now();
		for _ in 0..count {
			std::hint::black_box(work());
		}
		begin.elapsed()
	};
	while time(batch) < Duration::from_millis(10) && batch < 1 << 24 {
		batch *= 2;
	}
	let rounds = ((settings.seconds / time(batch).as_secs_f64()) as usize).clamp(5, 500);
	let before = (ALLOCATIONS.load(Relaxed), BYTES.load(Relaxed));
	let mut times: Vec<_> = (0..rounds).map(|_| time(batch) / batch).collect();
	let count = rounds as f64 * f64::from(batch);
	let allocations = (ALLOCATIONS.load(Relaxed) - before.0) as f64 / count;
	let bytes = (BYTES.load(Relaxed) - before.1) as f64 / count;
	times.sort_unstable();
	// `Duration` divides to whole nanoseconds, which is enough here.
	let at = |percent| percentile(&times, percent);
	println!(
		"{}\t-\t{workload}\t1\t{:.0}\t{:.3}\t{:.3}\t{:.3}\t0\t{allocations:.1}\t{bytes:.0}\t-\t-\t0",
		settings.label,
		1e6 / at(50.0),
		at(50.0),
		at(95.0),
		at(99.0),
	);
}
