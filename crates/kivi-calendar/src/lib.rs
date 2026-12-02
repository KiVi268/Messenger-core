//! Календарь KiVi Messenger (ADR-0019 в Messenger-KiVi): модель событий,
//! раскрытие повторений с часовыми поясами, «занят/свободен», порядок
//! изменений по версиям и проверка прав.
//!
//! Общий для Android, десктопа и iOS. Хранение — на платформе; здесь только
//! чистые функции над событиями. Модель повторяет `calendar.proto`
//! (messenger-protocol).

mod expand;
mod freebusy;
mod model;
mod sync;

pub use expand::{Occurrence, Reminder, expand, reminders};
pub use freebusy::{BusyInterval, FREE_BUSY_STEP_MS, FREE_BUSY_WEEKS, free_busy, free_busy_window};
pub use model::{
    AccessLevel, Event, EventSource, Frequency, ID_LEN, MAX_ATTENDEES, MAX_INTERVAL, MAX_LOCATION,
    MAX_NOTE, MAX_REMINDER_MINUTES, MAX_REMINDERS, MAX_TITLE, Recurrence, RecurrenceDay,
};
pub use sync::{
    OwnerEdit, RejectReason, SeriesSplit, VersionStep, check_participant_change,
    exclude_occurrence, prepare_owner_edit, redact_for_participant, split_series, version_step,
};

/// Ошибка календаря.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CalendarError {
    /// Событие, правило или параметр не по формату `calendar.proto`.
    #[error("invalid calendar data: {0}")]
    Invalid(String),
}
