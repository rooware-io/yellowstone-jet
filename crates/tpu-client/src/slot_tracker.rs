use {crate::slot::AtomicSlotTracker, std::sync::Arc, tokio::task::JoinHandle};

pub struct SlotTrackerOk {
    pub atomic_slot_tracker: Arc<AtomicSlotTracker>,
    pub join_handle: JoinHandle<()>,
}
