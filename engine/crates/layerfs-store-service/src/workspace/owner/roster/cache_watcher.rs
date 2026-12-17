//! Background watcher and lock-free shared coordinator for dynamic
//! per-Workspace SQLite overlay page-cache budgets.
use super::cache_budget::{compute_budgets, regime_budget, BudgetPlan, MountActivity};
use crate::workspace::owner::class::ServiceClass;
use crate::workspace::owner::state::Shared;
use layerfs_os::process::{memory_info, MemoryInfo, MemoryPressure, PressureMonitor, PressureWake};
use layerfs_overlay::Overlay;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_ACTIVE_POLL_MS: u64 = 2_000;
const MIN_SLEEP_MS: u64 = 25;

/// Process-wide monotonic milliseconds since first use.
pub(crate) fn monotonic_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let origin = EPOCH.get_or_init(Instant::now);
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Snapshot of one live Workspace's cache budget state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheMountStatus {
    pub namespace: i64,
    pub target_kib: u32,
    pub applied_kib: u32,
    pub activity_work: u64,
    pub busy: bool,
}

/// Snapshot of the global dynamic cache controller state and every live mount.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CacheBudgetStatus {
    pub pressure: MemoryPressure,
    pub total_budget_kib: u32,
    pub idle_kib: u32,
    pub per_mount_cap_kib: u32,
    pub resume_kib: u32,
    pub mounts: Vec<CacheMountStatus>,
}

/// Lock-free activity counters attached to one Workspace's [`Shared`].
pub struct CacheState {
    pub(crate) target_kib: AtomicU32,
    pub(crate) applied_kib: AtomicU32,
    pub(crate) last_active_ms: AtomicU64,
    pub(crate) activity_work: AtomicU64,
    pub(crate) pending_release: AtomicBool,
    pub(crate) coordinator: OnceLock<Arc<CacheCoordinator>>,
}

impl Default for CacheState {
    fn default() -> Self {
        Self {
            target_kib: AtomicU32::new(0),
            applied_kib: AtomicU32::new(0),
            last_active_ms: AtomicU64::new(monotonic_ms()),
            activity_work: AtomicU64::new(0),
            pending_release: AtomicBool::new(false),
            coordinator: OnceLock::new(),
        }
    }
}

impl CacheState {
    fn current_ms(&self) -> u64 {
        self.coordinator
            .get()
            .map_or_else(monotonic_ms, |coord| coord.now_ms())
    }

    pub(crate) fn attach(&self, coordinator: Arc<CacheCoordinator>, ceiling_kib: u32) {
        let now = coordinator.now_ms();
        let _ = self.coordinator.set(coordinator);
        self.applied_kib.store(ceiling_kib, Ordering::Relaxed);
        self.last_active_ms.store(now, Ordering::Relaxed);
        self.activity_work.store(0, Ordering::Relaxed);
    }

    pub(crate) fn prepare_job(&self, db: &Overlay, class: ServiceClass) {
        let now = self.current_ms();
        let prev_active = self.last_active_ms.swap(now, Ordering::Relaxed);
        let delta = match class {
            ServiceClass::Mutation => 4,
            ServiceClass::Source => 1,
            ServiceClass::General => 0,
        };
        if delta > 0 {
            self.activity_work.fetch_add(delta, Ordering::Relaxed);
        }
        let mut target = self.target_kib.load(Ordering::Relaxed);
        if let Some(coord) = self.coordinator.get() {
            let idle_after = coord.idle_after_ms.load(Ordering::Relaxed);
            let resume = coord.resume_kib.load(Ordering::Relaxed);
            if now.saturating_sub(prev_active) >= idle_after && resume > 0 && target < resume {
                target = resume;
                self.target_kib.store(target, Ordering::Relaxed);
                let _ = coord.monitor.wake();
            }
        }
        if target != 0 && db.pager_kib() != target {
            let _ = db.set_pager_kib(target);
            self.applied_kib.store(target, Ordering::Relaxed);
        }
    }

    pub(crate) fn finish_job(&self, db: &Overlay) {
        let target = self.target_kib.load(Ordering::Relaxed);
        if target != 0 && db.pager_kib() != target {
            let _ = db.set_pager_kib(target);
            self.applied_kib.store(target, Ordering::Relaxed);
        }
        if self.pending_release.swap(false, Ordering::AcqRel) {
            let _ = db.release_cache_memory();
        }
    }
}

/// Shared coordination handle between [`Workspaces`], [`Shared`] and the
/// background cache watcher thread.
pub(crate) struct CacheCoordinator {
    pub ceiling_kib: u32,
    pub resume_kib: AtomicU32,
    pub idle_after_ms: AtomicU64,
    pub monitor: Arc<PressureMonitor>,
    memory_override: Mutex<Option<MemoryInfo>>,
    event_pressure: Mutex<Option<(MemoryPressure, u64)>>,
    time_offset_ms: AtomicU64,
    last_decay_ms: AtomicU64,
    was_critical: AtomicBool,
}

impl CacheCoordinator {
    fn new(ceiling_kib: u32, monitor: Arc<PressureMonitor>) -> Self {
        let init_regime = regime_budget(ceiling_kib, memory_info());
        Self {
            ceiling_kib,
            resume_kib: AtomicU32::new(init_regime.per_mount_cap_kib),
            idle_after_ms: AtomicU64::new(init_regime.idle_after_ms),
            monitor,
            memory_override: Mutex::new(None),
            event_pressure: Mutex::new(None),
            time_offset_ms: AtomicU64::new(0),
            last_decay_ms: AtomicU64::new(monotonic_ms()),
            was_critical: AtomicBool::new(init_regime.critical_release),
        }
    }

    fn now_ms(&self) -> u64 {
        monotonic_ms().saturating_add(self.time_offset_ms.load(Ordering::Relaxed))
    }

    fn advance_clock_ms(&self, delta_ms: u64) {
        self.time_offset_ms.fetch_add(delta_ms, Ordering::Relaxed);
    }

    fn set_memory_override(&self, override_info: Option<MemoryInfo>) {
        *self
            .memory_override
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = override_info;
    }

    fn record_pressure_event(&self, pressure: MemoryPressure) {
        let mut slot = self
            .event_pressure
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = match pressure {
            MemoryPressure::Normal => None,
            other => Some((other, monotonic_ms())),
        };
    }

    fn sample_memory(&self) -> Option<MemoryInfo> {
        if let Some(override_info) = *self
            .memory_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Some(override_info);
        }
        let now = monotonic_ms();
        let ev = {
            let mut slot = self
                .event_pressure
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *slot {
                Some((level, ts)) if now.saturating_sub(ts) <= 10_000 => Some(level),
                Some(_) => {
                    *slot = None;
                    None
                }
                None => None,
            }
        };
        match (memory_info(), ev) {
            (Some(mut info), Some(level)) => {
                info.pressure = info.pressure.max(level);
                Some(info)
            }
            (Some(info), None) => Some(info),
            (None, _) => None,
        }
    }
}

/// Owns the mount roster snapshot and single `layerfs-cache-watch` thread.
pub(crate) struct CacheWatcher {
    coordinator: Arc<CacheCoordinator>,
    mounts: Arc<Mutex<BTreeMap<i64, Arc<Shared>>>>,
    rebalance_lock: Arc<Mutex<()>>,
    stopping: Arc<AtomicBool>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl CacheWatcher {
    pub(crate) fn start(ceiling_kib: u32) -> io::Result<Self> {
        let monitor = Arc::new(PressureMonitor::new()?);
        let coordinator = Arc::new(CacheCoordinator::new(ceiling_kib, monitor));
        let mounts: Arc<Mutex<BTreeMap<i64, Arc<Shared>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let rebalance_lock = Arc::new(Mutex::new(()));
        let stopping = Arc::new(AtomicBool::new(false));

        let watch_coord = Arc::clone(&coordinator);
        let watch_mounts = Arc::clone(&mounts);
        let watch_lock = Arc::clone(&rebalance_lock);
        let watch_stop = Arc::clone(&stopping);
        let handle = std::thread::Builder::new()
            .name("layerfs-cache-watch".to_owned())
            .spawn(move || watch_loop(&watch_coord, &watch_mounts, &watch_lock, &watch_stop))?;

        Ok(Self {
            coordinator,
            mounts,
            rebalance_lock,
            stopping,
            thread: Mutex::new(Some(handle)),
        })
    }

    pub(crate) fn register(&self, namespace: i64, shared: Arc<Shared>) {
        shared
            .cache
            .attach(Arc::clone(&self.coordinator), self.coordinator.ceiling_kib);
        let initial = self
            .coordinator
            .resume_kib
            .load(Ordering::Relaxed)
            .min(self.coordinator.ceiling_kib)
            .max(1);
        shared.cache.target_kib.store(initial, Ordering::Relaxed);
        self.mounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(namespace, shared);
    }

    pub(crate) fn unregister(&self, namespace: i64) {
        self.mounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&namespace);
    }

    pub(crate) fn get_shared(&self, namespace: i64) -> Option<Arc<Shared>> {
        self.mounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&namespace)
            .cloned()
    }

    pub(crate) fn wake(&self) {
        let _ = self.coordinator.monitor.wake();
    }

    pub(crate) fn rebalance_now(&self) -> CacheBudgetStatus {
        let _guard = self
            .rebalance_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let memory = self.coordinator.sample_memory();
        rebalance_at(
            &self.coordinator,
            &self.mounts,
            memory,
            self.coordinator.now_ms(),
            false,
        )
    }

    pub(crate) fn rebalance_with(
        &self,
        memory: Option<MemoryInfo>,
        advance_ms: u64,
    ) -> CacheBudgetStatus {
        let _guard = self
            .rebalance_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.coordinator.set_memory_override(memory);
        if advance_ms > 0 {
            self.coordinator.advance_clock_ms(advance_ms);
        }
        let effective_memory = self.coordinator.sample_memory();
        let force_release =
            effective_memory.is_some_and(|m| m.pressure == MemoryPressure::Critical);
        rebalance_at(
            &self.coordinator,
            &self.mounts,
            effective_memory,
            self.coordinator.now_ms(),
            force_release,
        )
    }

    pub(crate) fn status(&self) -> CacheBudgetStatus {
        let _guard = self
            .rebalance_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let snapshot = snapshot_mounts(&self.mounts);
        let memory = self.coordinator.sample_memory();
        let now = self.coordinator.now_ms();
        let activities = collect_activities(&snapshot, now);
        let plan = compute_budgets(self.coordinator.ceiling_kib, memory, now, &activities);
        build_status(&self.coordinator, &snapshot, &plan, now)
    }

    pub(crate) fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        let _ = self.coordinator.monitor.wake();
        if let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CacheWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn watch_loop(
    coord: &CacheCoordinator,
    mounts: &Mutex<BTreeMap<i64, Arc<Shared>>>,
    rebalance_lock: &Mutex<()>,
    stopping: &AtomicBool,
) {
    let mut urgent_critical = false;
    loop {
        if stopping.load(Ordering::Acquire) {
            break;
        }
        let (plan, any_above_idle) = {
            let _guard = rebalance_lock.lock().unwrap_or_else(|e| e.into_inner());
            let memory = coord.sample_memory();
            rebalance_plan_only(coord, mounts, memory, coord.now_ms(), urgent_critical)
        };
        urgent_critical = false;

        let timeout = match (plan.next_idle_check_ms, any_above_idle) {
            (Some(ms), _) => Some(Duration::from_millis(
                ms.clamp(MIN_SLEEP_MS, MAX_ACTIVE_POLL_MS),
            )),
            (None, true) => Some(Duration::from_millis(MAX_ACTIVE_POLL_MS)),
            (None, false) => None,
        };
        if stopping.load(Ordering::Acquire) {
            break;
        }
        match coord.monitor.wait(timeout) {
            Ok(PressureWake::Pressure(level)) => {
                coord.record_pressure_event(level);
                if level == MemoryPressure::Critical {
                    urgent_critical = true;
                }
            }
            Ok(PressureWake::Woken | PressureWake::Timeout) => {}
            Err(_) => {
                // Transient signal interruption (e.g. EINTR): next loop iteration checks `stopping`.
            }
        }
    }
}

fn snapshot_mounts(mounts: &Mutex<BTreeMap<i64, Arc<Shared>>>) -> Vec<Arc<Shared>> {
    mounts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect()
}

fn collect_activities(snapshot: &[Arc<Shared>], _now: u64) -> Vec<MountActivity> {
    snapshot
        .iter()
        .map(|s| MountActivity {
            namespace: s.namespace,
            last_active_ms: s.cache.last_active_ms.load(Ordering::Relaxed),
            activity_work: s.cache.activity_work.load(Ordering::Relaxed),
            in_flight: s.held.load(Ordering::Relaxed) > 0,
        })
        .collect()
}

fn rebalance_at(
    coord: &CacheCoordinator,
    mounts: &Mutex<BTreeMap<i64, Arc<Shared>>>,
    memory: Option<MemoryInfo>,
    now: u64,
    urgent_critical: bool,
) -> CacheBudgetStatus {
    let snapshot = snapshot_mounts(mounts);
    let activities = collect_activities(&snapshot, now);
    let plan = compute_budgets(coord.ceiling_kib, memory, now, &activities);
    apply_plan(coord, &snapshot, &plan, now, urgent_critical);
    build_status(coord, &snapshot, &plan, now)
}

fn rebalance_plan_only(
    coord: &CacheCoordinator,
    mounts: &Mutex<BTreeMap<i64, Arc<Shared>>>,
    memory: Option<MemoryInfo>,
    now: u64,
    urgent_critical: bool,
) -> (BudgetPlan, bool) {
    let snapshot = snapshot_mounts(mounts);
    let activities = collect_activities(&snapshot, now);
    let plan = compute_budgets(coord.ceiling_kib, memory, now, &activities);
    apply_plan(coord, &snapshot, &plan, now, urgent_critical);
    let any_above_idle = snapshot
        .iter()
        .any(|s| s.cache.applied_kib.load(Ordering::Relaxed) > plan.regime.idle_kib);
    (plan, any_above_idle)
}

fn apply_plan(
    coord: &CacheCoordinator,
    snapshot: &[Arc<Shared>],
    plan: &BudgetPlan,
    now: u64,
    urgent_critical: bool,
) {
    let count = u32::try_from(snapshot.len()).unwrap_or(u32::MAX).max(1);
    let resume = (plan.regime.total_budget_kib / count)
        .clamp(plan.regime.idle_kib, plan.regime.per_mount_cap_kib);
    coord.resume_kib.store(resume, Ordering::Relaxed);
    coord
        .idle_after_ms
        .store(plan.regime.idle_after_ms, Ordering::Relaxed);

    let prev_critical = coord
        .was_critical
        .swap(plan.regime.critical_release, Ordering::Relaxed);
    let mut need_release = urgent_critical || (!prev_critical && plan.regime.critical_release);

    let decay_due = {
        let last = coord.last_decay_ms.load(Ordering::Relaxed);
        now.saturating_sub(last) >= 1_000
            && coord
                .last_decay_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    };

    let mut deferred_expand = Vec::new();
    for (shared, &target) in snapshot.iter().zip(&plan.targets_kib) {
        shared.cache.target_kib.store(target, Ordering::Relaxed);
        let elapsed = now.saturating_sub(shared.cache.last_active_ms.load(Ordering::Relaxed));
        if elapsed >= plan.regime.idle_after_ms && shared.held.load(Ordering::Relaxed) == 0 {
            shared.cache.activity_work.store(0, Ordering::Relaxed);
        } else if decay_due {
            let cur = shared.cache.activity_work.load(Ordering::Relaxed);
            shared.cache.activity_work.store(cur / 2, Ordering::Relaxed);
        }

        let applied = shared.cache.applied_kib.load(Ordering::Relaxed);
        if applied == target && !need_release {
            continue;
        }
        if target > applied {
            deferred_expand.push((shared, target));
            continue;
        }
        apply_one_mount(shared, target, &mut need_release);
    }
    for (shared, target) in deferred_expand {
        apply_one_mount(shared, target, &mut need_release);
    }
}

fn apply_one_mount(shared: &Arc<Shared>, target: u32, need_release: &mut bool) {
    if let Ok(guard) = shared.state.try_lock() {
        if !guard.stopping {
            if let Some(db) = guard.db.as_deref() {
                if db.pager_kib() != target {
                    let _ = db.set_pager_kib(target);
                }
                shared.cache.applied_kib.store(target, Ordering::Relaxed);
                shared.cache.pending_release.store(false, Ordering::Release);
                if *need_release {
                    let _ = db.release_cache_memory();
                    *need_release = false;
                }
            }
        }
    } else if *need_release {
        shared.cache.pending_release.store(true, Ordering::Release);
        *need_release = false;
    }
}

fn build_status(
    coord: &CacheCoordinator,
    snapshot: &[Arc<Shared>],
    plan: &BudgetPlan,
    now: u64,
) -> CacheBudgetStatus {
    let mounts = snapshot
        .iter()
        .zip(&plan.targets_kib)
        .map(|(s, &computed_target)| {
            let elapsed = now.saturating_sub(s.cache.last_active_ms.load(Ordering::Relaxed));
            CacheMountStatus {
                namespace: s.namespace,
                target_kib: computed_target,
                applied_kib: s.cache.applied_kib.load(Ordering::Relaxed),
                activity_work: s.cache.activity_work.load(Ordering::Relaxed),
                busy: s.held.load(Ordering::Relaxed) > 0 || elapsed < plan.regime.idle_after_ms,
            }
        })
        .collect();
    CacheBudgetStatus {
        pressure: plan.regime.pressure,
        total_budget_kib: plan.regime.total_budget_kib,
        idle_kib: plan.regime.idle_kib,
        per_mount_cap_kib: plan.regime.per_mount_cap_kib,
        resume_kib: coord.resume_kib.load(Ordering::Relaxed),
        mounts,
    }
}
