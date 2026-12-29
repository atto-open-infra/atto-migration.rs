//! Coordinator reference. Source must be quiesced by an authorized runtime.
use atto_fencing::authority::{self, Guard, Phase, Record};
use atto_object_store::ObjectStore;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Authority(authority::Error),
    Invalid,
    NotQuiesced,
    DestinationRejected,
    Exhausted,
}
impl From<authority::Error> for Error {
    fn from(e: authority::Error) -> Self {
        Self::Authority(e)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    actor: String,
    source: Guard,
    destination: String,
    next_epoch: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Resolution {
    SourceUnchanged,
    DestinationCommitted(Record),
    AdvancedOrConflicting(Record),
}
/// Validate a consistent authoritative snapshot before cutover. Quiescence
/// is an explicit caller assertion, not a cryptographic proof.
pub fn prepare(
    store: &impl ObjectStore,
    actor: &str,
    source: &Guard,
    destination: &str,
    in_flight: usize,
    validate: impl FnOnce(&[u8]) -> bool,
) -> Result<Intent, Error> {
    if in_flight != 0 {
        return Err(Error::NotQuiesced);
    }
    if destination.is_empty() || destination == source.owner || destination.len() > 128 {
        return Err(Error::Invalid);
    }
    let r = authority::read(store, actor)?;
    if r.phase != Phase::Active || r.guard() != *source {
        return Err(Error::Invalid);
    }
    if !validate(&r.payload) {
        return Err(Error::DestinationRejected);
    }
    Ok(Intent {
        actor: actor.into(),
        source: source.clone(),
        destination: destination.into(),
        next_epoch: source.epoch.checked_add(1).ok_or(Error::Exhausted)?,
    })
}
/// Do not resume a source on an ambiguous error. Resolve the intent first.
pub fn cutover(store: &mut impl ObjectStore, intent: &Intent) -> Result<Record, Error> {
    Ok(authority::transfer(
        store,
        &intent.actor,
        &intent.source,
        &intent.destination,
    )?)
}
pub fn resolve(store: &impl ObjectStore, intent: &Intent) -> Result<Resolution, Error> {
    let r = authority::read(store, &intent.actor)?;
    if r.phase == Phase::Active && r.guard() == intent.source {
        return Ok(Resolution::SourceUnchanged);
    }
    if r.phase == Phase::Active
        && r.owner == intent.destination
        && r.epoch == intent.next_epoch
        && r.revision == intent.source.revision
    {
        return Ok(Resolution::DestinationCommitted(r));
    }
    Ok(Resolution::AdvancedOrConflicting(r))
}
#[cfg(test)]
mod tests {
    use super::*;
    use atto_object_store::{Condition, Error as StorageError, MemoryStore, Object, Version};
    #[test]
    fn validation_cutover_and_stale_source() {
        let mut s = MemoryStore::default();
        let a = authority::create(&mut s, "x", "n1", vec![42]).unwrap();
        assert_eq!(
            prepare(&s, "x", &a.guard(), "n2", 1, |_| true),
            Err(Error::NotQuiesced)
        );
        assert_eq!(
            prepare(&s, "x", &a.guard(), "n2", 0, |_| false),
            Err(Error::DestinationRejected)
        );
        let i = prepare(&s, "x", &a.guard(), "n2", 0, |b| b == [42]).unwrap();
        assert_eq!(resolve(&s, &i).unwrap(), Resolution::SourceUnchanged);
        let b = cutover(&mut s, &i).unwrap();
        assert_eq!(
            resolve(&s, &i).unwrap(),
            Resolution::DestinationCommitted(b.clone())
        );
        assert_eq!(
            authority::commit(&mut s, "x", &a.guard(), vec![9]),
            Err(authority::Error::Stale)
        );
        authority::commit(&mut s, "x", &b.guard(), vec![2]).unwrap();
        assert!(matches!(
            resolve(&s, &i).unwrap(),
            Resolution::AdvancedOrConflicting(_)
        ));
    }
    struct LostReceipt {
        inner: MemoryStore,
        lose: bool,
    }
    impl ObjectStore for LostReceipt {
        fn get(&self, k: &str) -> Result<Option<Object>, StorageError> {
            self.inner.get(k)
        }
        fn put(&mut self, k: &str, b: Vec<u8>, c: Condition) -> Result<Version, StorageError> {
            let v = self.inner.put(k, b, c)?;
            if self.lose {
                self.lose = false;
                Err(StorageError::Backend("receipt lost".into()))
            } else {
                Ok(v)
            }
        }
    }
    #[test]
    fn lost_receipt_is_resolved_from_authority() {
        let mut s = LostReceipt {
            inner: MemoryStore::default(),
            lose: false,
        };
        let a = authority::create(&mut s, "x", "n1", vec![1]).unwrap();
        let i = prepare(&s, "x", &a.guard(), "n3", 0, |_| true).unwrap();
        s.lose = true;
        assert!(cutover(&mut s, &i).is_err());
        assert!(matches!(
            resolve(&s, &i).unwrap(),
            Resolution::DestinationCommitted(_)
        ));
        assert_eq!(
            authority::commit(&mut s, "x", &a.guard(), vec![9]),
            Err(authority::Error::Stale)
        );
    }
}
