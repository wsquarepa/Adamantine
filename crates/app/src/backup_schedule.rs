//! When the desktop app takes its hourly backup (ADR-0024).
//!
//! While the directory is unlocked the app asks [`decide_hourly_backup`] on a timer, with plain
//! values for what it knows; the decision is pure. Once one is due the app runs
//! [`create_snapshot_if_changed`] as a backup data operation, which writes a backup point only when
//! the database's plaintext hash differs from the newest point's.
//!
//! [`create_snapshot_if_changed`]: adamantine_backup::snapshot::create_snapshot_if_changed

use std::time::Duration;

use crate::data_operation::DataOperation;

/// How long after the last hourly attempt, or after unlocking, the next one is due. Fixed, not
/// configurable (ADR-0024).
pub const HOURLY_BACKUP_PERIOD: Duration = Duration::from_secs(60 * 60);

/// What the schedule weighs, as the app knows it at a tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HourlyBackupState {
    /// `[backup] enabled`.
    pub enabled: bool,
    /// Time since the last hourly attempt that got past the blockers, or since unlocking.
    pub since_last_attempt: Duration,
    pub reply_streaming: bool,
    /// The backup index cannot open until the user fixes it by hand, so a backup would fail.
    pub index_unavailable: bool,
}

/// Whether to take the hourly backup now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HourlyBackupDecision {
    /// Automatic backups are off.
    Off,
    NotDue,
    /// Due, but something stands in the way; the next tick asks again.
    Blocked(HourlyBackupBlocker),
    /// Begin the backup as a data operation, which can still be refused with
    /// [`HourlyBackupBlocker::DataOperation`].
    Due,
}

/// What keeps a due hourly backup from running now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HourlyBackupBlocker {
    IndexUnavailable,
    ReplyStreaming,
    DataOperation(DataOperation),
}

/// Decides whether the hourly backup runs now, from `state`.
pub fn decide_hourly_backup(state: &HourlyBackupState) -> HourlyBackupDecision {
    if !state.enabled {
        return HourlyBackupDecision::Off;
    }
    if state.since_last_attempt < HOURLY_BACKUP_PERIOD {
        return HourlyBackupDecision::NotDue;
    }
    if state.index_unavailable {
        HourlyBackupDecision::Blocked(HourlyBackupBlocker::IndexUnavailable)
    } else if state.reply_streaming {
        HourlyBackupDecision::Blocked(HourlyBackupBlocker::ReplyStreaming)
    } else {
        HourlyBackupDecision::Due
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HOURLY_BACKUP_PERIOD, HourlyBackupBlocker, HourlyBackupDecision, HourlyBackupState,
        decide_hourly_backup,
    };

    const IDLE_FOR_AN_HOUR: HourlyBackupState = HourlyBackupState {
        enabled: true,
        since_last_attempt: HOURLY_BACKUP_PERIOD,
        reply_streaming: false,
        index_unavailable: false,
    };

    #[test]
    fn a_streaming_reply_holds_a_due_backup_back() {
        let state = HourlyBackupState {
            reply_streaming: true,
            ..IDLE_FOR_AN_HOUR
        };

        assert_eq!(
            decide_hourly_backup(&state),
            HourlyBackupDecision::Blocked(HourlyBackupBlocker::ReplyStreaming)
        );
    }
}
