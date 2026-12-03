//! Модель календаря: повторяет `calendar.proto` (messenger-protocol), поля —
//! один в один, чтобы платформа перекладывала их без перевода смыслов.

use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use chrono_tz::Tz;

use crate::CalendarError;

/// Событие календаря (`kivi.content.v1.CalendarEvent`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Event {
    /// 16 байт.
    pub event_id: Vec<u8>,
    /// Автор: UUID, 16 байт.
    pub author_account_id: Vec<u8>,
    pub title: String,
    pub location: String,
    pub note: String,
    /// `start` и `end` — `LocalDate`, `end` не входит в событие.
    pub all_day: bool,
    /// `LocalDateTime` (`YYYY-MM-DDTHH:MM[:SS]`) или `LocalDate` (`YYYY-MM-DD`).
    pub start: String,
    pub end: String,
    /// Пояс IANA; пусто — «плавающее» время (по поясу смотрящего).
    pub time_zone: String,
    pub recurrence: Option<Recurrence>,
    pub exdates: Vec<String>,
    /// Изменённый экземпляр: `event_id` исходного события и начало экземпляра.
    pub recurring_event_id: Vec<u8>,
    pub recurrence_id: String,
    pub attendee_account_ids: Vec<Vec<u8>>,
    pub version: u64,
    pub last_editor_account_id: Vec<u8>,
    pub deleted: bool,
    pub updated_at_ms: u64,
    pub source: EventSource,
    pub reminder_minutes: Vec<u32>,
}

/// Правило повторения (`kivi.content.v1.Recurrence`, подмножество RRULE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recurrence {
    pub frequency: Frequency,
    /// 1–999; 0 читается как 1.
    pub interval: u32,
    pub by_day: Vec<RecurrenceDay>,
    pub by_month_day: Vec<i32>,
    /// 0 — без ограничения.
    pub count: u32,
    /// Пусто — без ограничения.
    pub until: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecurrenceDay {
    pub weekday: chrono::Weekday,
    /// 0 — каждый такой день; ±1–5 — номер в месяце (только MONTHLY).
    pub ordinal: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventSource {
    #[default]
    Kivi,
    Imported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessLevel {
    Full,
    FreeBusy,
}

pub const ID_LEN: usize = 16;
pub const MAX_TITLE: usize = 200;
pub const MAX_LOCATION: usize = 500;
pub const MAX_NOTE: usize = 4000;
pub const MAX_INTERVAL: u32 = 999;
pub const MAX_ATTENDEES: usize = 100;
pub const MAX_REMINDERS: usize = 5;
/// Напоминание не раньше чем за 4 недели.
pub const MAX_REMINDER_MINUTES: u32 = 4 * 7 * 24 * 60;

/// Момент события: дата (весь день) или местные дата и время.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum When {
    Date(NaiveDate),
    DateTime(NaiveDateTime),
}

impl When {
    pub(crate) fn naive(self) -> NaiveDateTime {
        match self {
            When::Date(d) => d.and_time(NaiveTime::MIN),
            When::DateTime(dt) => dt,
        }
    }
}

pub(crate) fn parse_date(s: &str) -> Option<NaiveDate> {
    if s.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

pub(crate) fn parse_datetime(s: &str) -> Option<NaiveDateTime> {
    match s.len() {
        16 => NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M").ok(),
        19 => NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").ok(),
        _ => None,
    }
}

/// `LocalDate` или `LocalDateTime`.
pub(crate) fn parse_when(s: &str) -> Option<When> {
    parse_date(s)
        .map(When::Date)
        .or_else(|| parse_datetime(s).map(When::DateTime))
}

/// Форматирует местное время экземпляра так же, как `start` события.
pub(crate) fn format_like(start: &str, all_day: bool, at: NaiveDateTime) -> String {
    if all_day {
        at.format("%Y-%m-%d").to_string()
    } else if start.len() == 16 {
        at.format("%Y-%m-%dT%H:%M").to_string()
    } else {
        at.format("%Y-%m-%dT%H:%M:%S").to_string()
    }
}

pub(crate) fn parse_tz(name: &str) -> Result<Tz, CalendarError> {
    name.parse::<Tz>()
        .map_err(|_| CalendarError::Invalid(format!("unknown time zone: {name}")))
}

fn invalid(msg: impl Into<String>) -> CalendarError {
    CalendarError::Invalid(msg.into())
}

fn chars(s: &str) -> usize {
    s.chars().count()
}

impl Event {
    /// Начало и конец события.
    pub(crate) fn bounds(&self) -> Result<(When, When), CalendarError> {
        if self.all_day {
            let s = parse_date(&self.start).ok_or_else(|| invalid("start is not a LocalDate"))?;
            let e = parse_date(&self.end).ok_or_else(|| invalid("end is not a LocalDate"))?;
            Ok((When::Date(s), When::Date(e)))
        } else {
            let s = parse_datetime(&self.start)
                .ok_or_else(|| invalid("start is not a LocalDateTime"))?;
            let e =
                parse_datetime(&self.end).ok_or_else(|| invalid("end is not a LocalDateTime"))?;
            Ok((When::DateTime(s), When::DateTime(e)))
        }
    }

    /// Проверка события по правилам `calendar.proto`. Недействительное
    /// событие получатель отбрасывает.
    pub fn validate(&self) -> Result<(), CalendarError> {
        if self.event_id.len() != ID_LEN {
            return Err(invalid("event_id must be 16 bytes"));
        }
        if self.author_account_id.len() != ID_LEN {
            return Err(invalid("author_account_id must be 16 bytes"));
        }
        if !self.last_editor_account_id.is_empty() && self.last_editor_account_id.len() != ID_LEN {
            return Err(invalid("last_editor_account_id must be 16 bytes"));
        }
        if self.deleted {
            // От удалённого события нужны только идентификаторы.
            return Ok(());
        }
        let title = chars(self.title.trim());
        // Импортированное событие без деталей приходит без названия.
        let title_ok = (1..=MAX_TITLE).contains(&title)
            || (title == 0 && self.source == EventSource::Imported);
        if !title_ok {
            return Err(invalid("title must be 1-200 characters"));
        }
        if chars(&self.location) > MAX_LOCATION {
            return Err(invalid("location is too long"));
        }
        if chars(&self.note) > MAX_NOTE {
            return Err(invalid("note is too long"));
        }
        let (start, end) = self.bounds()?;
        if self.all_day {
            if end <= start {
                return Err(invalid("all-day end must be after start"));
            }
            if !self.time_zone.is_empty() {
                return Err(invalid("all-day event has no time zone"));
            }
        } else {
            if end < start {
                return Err(invalid("end is before start"));
            }
            if !self.time_zone.is_empty() {
                parse_tz(&self.time_zone)?;
            }
        }
        for ex in &self.exdates {
            parse_when(ex).ok_or_else(|| invalid("bad exdate"))?;
        }
        if self.recurring_event_id.is_empty() {
            if !self.recurrence_id.is_empty() {
                return Err(invalid("recurrence_id without recurring_event_id"));
            }
        } else {
            if self.recurring_event_id.len() != ID_LEN {
                return Err(invalid("recurring_event_id must be 16 bytes"));
            }
            parse_when(&self.recurrence_id).ok_or_else(|| invalid("bad recurrence_id"))?;
            if self.recurrence.is_some() {
                return Err(invalid("an overridden instance has no recurrence"));
            }
        }
        if let Some(rule) = &self.recurrence {
            rule.validate()?;
        }
        if self.attendee_account_ids.len() > MAX_ATTENDEES
            || self.attendee_account_ids.iter().any(|a| a.len() != ID_LEN)
        {
            return Err(invalid("bad attendees"));
        }
        if self.reminder_minutes.len() > MAX_REMINDERS
            || self
                .reminder_minutes
                .iter()
                .any(|m| *m > MAX_REMINDER_MINUTES)
        {
            return Err(invalid("bad reminders"));
        }
        Ok(())
    }
}

impl Recurrence {
    pub(crate) fn interval(&self) -> u32 {
        self.interval.max(1)
    }

    pub fn validate(&self) -> Result<(), CalendarError> {
        if self.interval > MAX_INTERVAL {
            return Err(invalid("interval must be 1-999"));
        }
        if self.count > 0 && !self.until.is_empty() {
            return Err(invalid("count and until together"));
        }
        if !self.until.is_empty() {
            parse_when(&self.until).ok_or_else(|| invalid("bad until"))?;
        }
        match self.frequency {
            Frequency::Daily | Frequency::Yearly => {
                if !self.by_day.is_empty() || !self.by_month_day.is_empty() {
                    return Err(invalid("by_day and by_month_day are not supported here"));
                }
            }
            Frequency::Weekly => {
                if !self.by_month_day.is_empty() {
                    return Err(invalid("by_month_day with WEEKLY"));
                }
                if self.by_day.iter().any(|d| d.ordinal != 0) {
                    return Err(invalid("ordinal with WEEKLY"));
                }
            }
            Frequency::Monthly => {
                if !self.by_day.is_empty() && !self.by_month_day.is_empty() {
                    return Err(invalid("by_day and by_month_day together"));
                }
                if self.by_day.iter().any(|d| !(-5..=5).contains(&d.ordinal)) {
                    return Err(invalid("ordinal must be -5..5"));
                }
                if self
                    .by_month_day
                    .iter()
                    .any(|d| *d == 0 || !(-31..=31).contains(d))
                {
                    return Err(invalid("by_month_day must be ±1..31"));
                }
            }
        }
        Ok(())
    }
}
