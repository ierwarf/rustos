//! Publish worker progress before notifying the broker; failed sends do not wake it.

pub(crate) fn publish_then_notify<E>(
    publish: impl FnOnce() -> Result<(), E>,
    notify: impl FnOnce(),
) -> Result<(), E> {
    publish()?;
    notify();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn failed_publish_does_not_notify() {
        let notified = Cell::new(false);
        assert_eq!(publish_then_notify(|| Err(7), || notified.set(true)), Err(7));
        assert!(!notified.get());
    }
}
