use {
    crate::{slot::AtomicSlotTracker, slot_tracker::SlotTrackerOk},
    solana_client::nonblocking::pubsub_client::{PubsubClient, PubsubClientError},
    std::sync::Arc,
    tokio::sync::oneshot,
    tokio_stream::StreamExt,
};

struct AutoCloseSlotTracker {
    slot_tracker: Arc<AtomicSlotTracker>,
}

impl Drop for AutoCloseSlotTracker {
    fn drop(&mut self) {
        self.slot_tracker
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

type PubsubClientResult<T> = Result<T, PubsubClientError>;

#[derive(Debug, thiserror::Error)]
#[error("websocket slot tracker task ended before it reported an initial slot")]
pub struct WebsocketSlotTrackerInitializationError;

async fn websocket_atomic_slot_tracker_loop(
    pubsub_client: Arc<PubsubClient>,
    to_drop: AutoCloseSlotTracker,
    initial_slot_tx: oneshot::Sender<Option<PubsubClientResult<u64>>>,
) {
    let (mut slot_stream, unsubscribe) = match pubsub_client.slot_subscribe().await {
        Ok(stream_and_unsubscribe) => stream_and_unsubscribe,
        Err(err) => {
            let _ = initial_slot_tx.send(Some(Err(err)));
            drop(to_drop);
            return;
        }
    };

    let Some(slot_info) = slot_stream.next().await else {
        let _ = initial_slot_tx.send(None);
        unsubscribe().await;
        drop(to_drop);
        return;
    };

    let shared = Arc::clone(&to_drop.slot_tracker);
    let mut current_slot = slot_info.slot;
    shared
        .slot
        .store(current_slot, std::sync::atomic::Ordering::Relaxed);
    let _ = initial_slot_tx.send(Some(Ok(current_slot)));

    while let Some(slot_info) = slot_stream.next().await {
        let slot = slot_info.slot;
        if slot <= current_slot {
            continue;
        }

        current_slot = slot;
        tracing::trace!("Websocket slot tracker received slot update: {}", slot);
        shared
            .slot
            .store(current_slot, std::sync::atomic::Ordering::Relaxed);
    }

    tracing::warn!("Websocket slot tracker stream ended");
    unsubscribe().await;
    drop(to_drop);
}

///
/// Creates an [`AtomicSlotTracker`] that tracks the latest slot from websocket `slotSubscribe`.
///
pub async fn websocket_atomic_slot_tracker(
    endpoint: impl AsRef<str>,
) -> PubsubClientResult<Option<SlotTrackerOk>> {
    let pubsub_client = Arc::new(PubsubClient::new(endpoint.as_ref()).await?);
    let shared = Arc::new(AtomicSlotTracker::new(0));
    let to_drop = AutoCloseSlotTracker {
        slot_tracker: Arc::clone(&shared),
    };
    let (initial_slot_tx, initial_slot_rx) = oneshot::channel();

    let jh = tokio::spawn(websocket_atomic_slot_tracker_loop(
        Arc::clone(&pubsub_client),
        to_drop,
        initial_slot_tx,
    ));

    match initial_slot_rx.await {
        Ok(Some(Ok(_))) => Ok(Some(SlotTrackerOk {
            atomic_slot_tracker: shared,
            join_handle: jh,
        })),
        Ok(Some(Err(err))) => {
            jh.abort();
            Err(err)
        }
        Ok(None) => {
            jh.abort();
            Ok(None)
        }
        Err(_) => {
            jh.abort();
            Err(PubsubClientError::UnexpectedMessageError(
                WebsocketSlotTrackerInitializationError.to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_init_error_is_human_readable() {
        let err = WebsocketSlotTrackerInitializationError;
        assert!(err.to_string().contains("initial slot"));
    }
}
