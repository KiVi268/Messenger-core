//! «Занят/свободен» для ограниченного доступа (ADR-0019, п. 5).

use chrono::{DateTime, Datelike, Days, NaiveTime, Utc};

use crate::CalendarError;
use crate::expand::{expand, resolve};
use crate::model::{Event, parse_tz};

/// Шаг округления границ занятости: 15 минут.
pub const FREE_BUSY_STEP_MS: i64 = 15 * 60 * 1000;
/// Окно занятости: 8 недель.
pub const FREE_BUSY_WEEKS: u64 = 8;

/// Занятый интервал (Unix, мс).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusyInterval {
    pub start_ms: i64,
    pub end_ms: i64,
}

/// Окно занятости: от 00:00 понедельника текущей недели в поясе владельца
/// на 8 недель вперёд.
pub fn free_busy_window(now_ms: i64, owner_time_zone: &str) -> Result<(i64, i64), CalendarError> {
    let tz = parse_tz(owner_time_zone)?;
    let now = DateTime::<Utc>::from_timestamp_millis(now_ms)
        .ok_or_else(|| CalendarError::Invalid("bad now_ms".into()))?;
    let today = now.with_timezone(&tz).date_naive();
    let monday = today - Days::new(u64::from(today.weekday().num_days_from_monday()));
    let end = monday + Days::new(7 * FREE_BUSY_WEEKS);
    Ok((
        resolve(tz, monday.and_time(NaiveTime::MIN)).timestamp_millis(),
        resolve(tz, end.and_time(NaiveTime::MIN)).timestamp_millis(),
    ))
}

/// Занятость в окне: повторения раскрыты, пересекающиеся и соседние
/// интервалы слиты, границы округлены наружу до 15 минут и обрезаны по окну.
///
/// События на весь день занятостью не считаются (как «свободен» по умолчанию
/// в Google и Outlook): день рождения не должен закрывать весь день.
/// События без длительности тоже не занимают времени.
pub fn free_busy(
    events: &[Event],
    window_start_ms: i64,
    window_end_ms: i64,
    owner_time_zone: &str,
) -> Result<Vec<BusyInterval>, CalendarError> {
    let mut spans: Vec<BusyInterval> =
        expand(events, window_start_ms, window_end_ms, owner_time_zone)?
            .into_iter()
            .filter(|o| !o.all_day && o.end_ms > o.start_ms)
            .map(|o| BusyInterval {
                start_ms: o.start_ms.div_euclid(FREE_BUSY_STEP_MS) * FREE_BUSY_STEP_MS,
                end_ms: (o.end_ms + FREE_BUSY_STEP_MS - 1).div_euclid(FREE_BUSY_STEP_MS)
                    * FREE_BUSY_STEP_MS,
            })
            .map(|b| BusyInterval {
                start_ms: b.start_ms.max(window_start_ms),
                end_ms: b.end_ms.min(window_end_ms),
            })
            .filter(|b| b.end_ms > b.start_ms)
            .collect();
    spans.sort_by_key(|b| b.start_ms);
    let mut merged: Vec<BusyInterval> = Vec::with_capacity(spans.len());
    for b in spans {
        match merged.last_mut() {
            Some(last) if b.start_ms <= last.end_ms => last.end_ms = last.end_ms.max(b.end_ms),
            _ => merged.push(b),
        }
    }
    Ok(merged)
}
