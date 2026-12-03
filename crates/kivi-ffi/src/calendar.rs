//! Календарь (ADR-0019): тонкий слой над `kivi-calendar`. Поля записей —
//! как в `kivi.content.v1.CalendarEvent`, платформа перекладывает их из
//! protobuf и обратно один в один.

use kivi_calendar as cal;

use crate::KiviError;

impl From<cal::CalendarError> for KiviError {
    fn from(err: cal::CalendarError) -> Self {
        match err {
            cal::CalendarError::Invalid(v) => Self::Malformed(v),
        }
    }
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalFrequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalWeekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalEventSource {
    Kivi,
    Imported,
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalAccessLevel {
    Full,
    FreeBusy,
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalVersionStep {
    Apply,
    Stale,
    Gap,
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalRejectReason {
    NoAccess,
    NotAuthor,
    Invalid,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalRecurrenceDay {
    pub weekday: CalWeekday,
    pub ordinal: i32,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalRecurrence {
    pub frequency: CalFrequency,
    pub interval: u32,
    pub by_day: Vec<CalRecurrenceDay>,
    pub by_month_day: Vec<i32>,
    pub count: u32,
    pub until: String,
}

/// Событие календаря: поля `kivi.content.v1.CalendarEvent`.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalEvent {
    pub event_id: Vec<u8>,
    pub author_account_id: Vec<u8>,
    pub title: String,
    pub location: String,
    pub note: String,
    pub all_day: bool,
    pub start: String,
    pub end: String,
    pub time_zone: String,
    pub recurrence: Option<CalRecurrence>,
    pub exdates: Vec<String>,
    pub recurring_event_id: Vec<u8>,
    pub recurrence_id: String,
    pub attendee_account_ids: Vec<Vec<u8>>,
    pub version: u64,
    pub last_editor_account_id: Vec<u8>,
    pub deleted: bool,
    pub updated_at_ms: u64,
    pub source: CalEventSource,
    pub reminder_minutes: Vec<u32>,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalOccurrence {
    pub event_id: Vec<u8>,
    pub recurrence_id: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub all_day: bool,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalReminder {
    pub event_id: Vec<u8>,
    pub recurrence_id: String,
    pub fire_at_ms: i64,
    pub start_ms: i64,
    pub minutes_before: u32,
}

#[derive(uniffi::Record, Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalInterval {
    pub start_ms: i64,
    pub end_ms: i64,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalOwnerEdit {
    pub event: CalEvent,
    pub notify_author: bool,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CalSeriesSplit {
    pub head: Option<CalEvent>,
    pub tail: CalEvent,
}

// ---------- преобразования ----------

impl From<CalFrequency> for cal::Frequency {
    fn from(v: CalFrequency) -> Self {
        match v {
            CalFrequency::Daily => Self::Daily,
            CalFrequency::Weekly => Self::Weekly,
            CalFrequency::Monthly => Self::Monthly,
            CalFrequency::Yearly => Self::Yearly,
        }
    }
}

impl From<cal::Frequency> for CalFrequency {
    fn from(v: cal::Frequency) -> Self {
        match v {
            cal::Frequency::Daily => Self::Daily,
            cal::Frequency::Weekly => Self::Weekly,
            cal::Frequency::Monthly => Self::Monthly,
            cal::Frequency::Yearly => Self::Yearly,
        }
    }
}

impl From<CalWeekday> for chrono::Weekday {
    fn from(v: CalWeekday) -> Self {
        match v {
            CalWeekday::Monday => Self::Mon,
            CalWeekday::Tuesday => Self::Tue,
            CalWeekday::Wednesday => Self::Wed,
            CalWeekday::Thursday => Self::Thu,
            CalWeekday::Friday => Self::Fri,
            CalWeekday::Saturday => Self::Sat,
            CalWeekday::Sunday => Self::Sun,
        }
    }
}

impl From<chrono::Weekday> for CalWeekday {
    fn from(v: chrono::Weekday) -> Self {
        match v {
            chrono::Weekday::Mon => Self::Monday,
            chrono::Weekday::Tue => Self::Tuesday,
            chrono::Weekday::Wed => Self::Wednesday,
            chrono::Weekday::Thu => Self::Thursday,
            chrono::Weekday::Fri => Self::Friday,
            chrono::Weekday::Sat => Self::Saturday,
            chrono::Weekday::Sun => Self::Sunday,
        }
    }
}

impl From<CalAccessLevel> for cal::AccessLevel {
    fn from(v: CalAccessLevel) -> Self {
        match v {
            CalAccessLevel::Full => Self::Full,
            CalAccessLevel::FreeBusy => Self::FreeBusy,
        }
    }
}

impl From<CalRecurrence> for cal::Recurrence {
    fn from(r: CalRecurrence) -> Self {
        Self {
            frequency: r.frequency.into(),
            interval: r.interval,
            by_day: r
                .by_day
                .into_iter()
                .map(|d| cal::RecurrenceDay {
                    weekday: d.weekday.into(),
                    ordinal: d.ordinal,
                })
                .collect(),
            by_month_day: r.by_month_day,
            count: r.count,
            until: r.until,
        }
    }
}

impl From<cal::Recurrence> for CalRecurrence {
    fn from(r: cal::Recurrence) -> Self {
        Self {
            frequency: r.frequency.into(),
            interval: r.interval,
            by_day: r
                .by_day
                .into_iter()
                .map(|d| CalRecurrenceDay {
                    weekday: d.weekday.into(),
                    ordinal: d.ordinal,
                })
                .collect(),
            by_month_day: r.by_month_day,
            count: r.count,
            until: r.until,
        }
    }
}

impl From<CalEvent> for cal::Event {
    fn from(e: CalEvent) -> Self {
        Self {
            event_id: e.event_id,
            author_account_id: e.author_account_id,
            title: e.title,
            location: e.location,
            note: e.note,
            all_day: e.all_day,
            start: e.start,
            end: e.end,
            time_zone: e.time_zone,
            recurrence: e.recurrence.map(Into::into),
            exdates: e.exdates,
            recurring_event_id: e.recurring_event_id,
            recurrence_id: e.recurrence_id,
            attendee_account_ids: e.attendee_account_ids,
            version: e.version,
            last_editor_account_id: e.last_editor_account_id,
            deleted: e.deleted,
            updated_at_ms: e.updated_at_ms,
            source: match e.source {
                CalEventSource::Kivi => cal::EventSource::Kivi,
                CalEventSource::Imported => cal::EventSource::Imported,
            },
            reminder_minutes: e.reminder_minutes,
        }
    }
}

impl From<cal::Event> for CalEvent {
    fn from(e: cal::Event) -> Self {
        Self {
            event_id: e.event_id,
            author_account_id: e.author_account_id,
            title: e.title,
            location: e.location,
            note: e.note,
            all_day: e.all_day,
            start: e.start,
            end: e.end,
            time_zone: e.time_zone,
            recurrence: e.recurrence.map(Into::into),
            exdates: e.exdates,
            recurring_event_id: e.recurring_event_id,
            recurrence_id: e.recurrence_id,
            attendee_account_ids: e.attendee_account_ids,
            version: e.version,
            last_editor_account_id: e.last_editor_account_id,
            deleted: e.deleted,
            updated_at_ms: e.updated_at_ms,
            source: match e.source {
                cal::EventSource::Kivi => CalEventSource::Kivi,
                cal::EventSource::Imported => CalEventSource::Imported,
            },
            reminder_minutes: e.reminder_minutes,
        }
    }
}

fn to_core(events: Vec<CalEvent>) -> Vec<cal::Event> {
    events.into_iter().map(Into::into).collect()
}

// ---------- функции ----------

/// Проверить событие по правилам `calendar.proto`. Недействительное —
/// `KiviError.Malformed` с причиной.
#[uniffi::export]
pub fn calendar_validate_event(event: CalEvent) -> Result<(), KiviError> {
    Ok(cal::Event::from(event).validate()?)
}

/// Экземпляры событий в окне `[from_ms, to_ms)` по возрастанию начала.
/// `viewer_time_zone` — пояс IANA смотрящего (события на весь день и без
/// пояса).
#[uniffi::export]
pub fn calendar_expand(
    events: Vec<CalEvent>,
    from_ms: i64,
    to_ms: i64,
    viewer_time_zone: String,
) -> Result<Vec<CalOccurrence>, KiviError> {
    Ok(
        cal::expand(&to_core(events), from_ms, to_ms, &viewer_time_zone)?
            .into_iter()
            .map(|o| CalOccurrence {
                event_id: o.event_id,
                recurrence_id: o.recurrence_id,
                start_ms: o.start_ms,
                end_ms: o.end_ms,
                all_day: o.all_day,
            })
            .collect(),
    )
}

/// Напоминания, срабатывающие в `[from_ms, to_ms)`.
#[uniffi::export]
pub fn calendar_reminders(
    events: Vec<CalEvent>,
    from_ms: i64,
    to_ms: i64,
    viewer_time_zone: String,
) -> Result<Vec<CalReminder>, KiviError> {
    Ok(
        cal::reminders(&to_core(events), from_ms, to_ms, &viewer_time_zone)?
            .into_iter()
            .map(|r| CalReminder {
                event_id: r.event_id,
                recurrence_id: r.recurrence_id,
                fire_at_ms: r.fire_at_ms,
                start_ms: r.start_ms,
                minutes_before: r.minutes_before,
            })
            .collect(),
    )
}

/// Окно занятости: от понедельника текущей недели на 8 недель.
#[uniffi::export]
pub fn calendar_free_busy_window(
    now_ms: i64,
    owner_time_zone: String,
) -> Result<CalInterval, KiviError> {
    let (start_ms, end_ms) = cal::free_busy_window(now_ms, &owner_time_zone)?;
    Ok(CalInterval { start_ms, end_ms })
}

/// Занятость в окне для `CalendarFreeBusy`.
#[uniffi::export]
pub fn calendar_free_busy(
    events: Vec<CalEvent>,
    window: CalInterval,
    owner_time_zone: String,
) -> Result<Vec<CalInterval>, KiviError> {
    Ok(cal::free_busy(
        &to_core(events),
        window.start_ms,
        window.end_ms,
        &owner_time_zone,
    )?
    .into_iter()
    .map(|b| CalInterval {
        start_ms: b.start_ms,
        end_ms: b.end_ms,
    })
    .collect())
}

/// Применять ли изменение с версией `incoming` при известной `known`.
#[uniffi::export]
pub fn calendar_version_step(known: u64, incoming: u64) -> CalVersionStep {
    match cal::version_step(known, incoming) {
        cal::VersionStep::Apply => CalVersionStep::Apply,
        cal::VersionStep::Stale => CalVersionStep::Stale,
        cal::VersionStep::Gap => CalVersionStep::Gap,
    }
}

/// Проверка изменения участника на основном устройстве владельца. `null` —
/// принять.
#[uniffi::export]
pub fn calendar_check_participant_change(
    sender_account_id: Vec<u8>,
    level: Option<CalAccessLevel>,
    existing: Option<CalEvent>,
    series_master: Option<CalEvent>,
    change: CalEvent,
) -> Option<CalRejectReason> {
    let existing = existing.map(cal::Event::from);
    let master = series_master.map(cal::Event::from);
    cal::check_participant_change(
        &sender_account_id,
        level.map(Into::into),
        existing.as_ref(),
        master.as_ref(),
        &change.into(),
    )
    .err()
    .map(|r| match r {
        cal::RejectReason::NoAccess => CalRejectReason::NoAccess,
        cal::RejectReason::NotAuthor => CalRejectReason::NotAuthor,
        cal::RejectReason::Invalid => CalRejectReason::Invalid,
    })
}

/// Правка или удаление события владельцем: автор прежний, `last_editor` —
/// владелец.
#[uniffi::export]
pub fn calendar_prepare_owner_edit(
    existing: Option<CalEvent>,
    edited: CalEvent,
    owner_account_id: Vec<u8>,
) -> CalOwnerEdit {
    let existing = existing.map(cal::Event::from);
    let r = cal::prepare_owner_edit(existing.as_ref(), edited.into(), &owner_account_id);
    CalOwnerEdit {
        event: r.event.into(),
        notify_author: r.notify_author,
    }
}

/// Копия события для участника.
#[uniffi::export]
pub fn calendar_redact_for_participant(event: CalEvent, share_imported_details: bool) -> CalEvent {
    cal::redact_for_participant(&event.into(), share_imported_details).into()
}

/// «Только это»: исключить экземпляр серии.
#[uniffi::export]
pub fn calendar_exclude_occurrence(
    event: CalEvent,
    recurrence_id: String,
) -> Result<CalEvent, KiviError> {
    Ok(cal::exclude_occurrence(&event.into(), &recurrence_id)?.into())
}

/// «Это и следующие»: разрезать серию на экземпляре.
#[uniffi::export]
pub fn calendar_split_series(
    event: CalEvent,
    recurrence_id: String,
    new_event_id: Vec<u8>,
) -> Result<CalSeriesSplit, KiviError> {
    let s = cal::split_series(&event.into(), &recurrence_id, &new_event_id)?;
    Ok(CalSeriesSplit {
        head: s.head.map(Into::into),
        tail: s.tail.into(),
    })
}
