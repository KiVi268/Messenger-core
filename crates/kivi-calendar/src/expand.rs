//! Раскрытие повторений в экземпляры с учётом часовых поясов.

use std::collections::{HashMap, HashSet};

use chrono::{
    DateTime, Datelike, Days, Duration, Months, NaiveDate, NaiveDateTime, Offset, TimeZone, Utc,
    Weekday,
};
use chrono_tz::Tz;

use crate::CalendarError;
use crate::model::{Event, Frequency, Recurrence, When, format_like, parse_tz, parse_when};

/// Сколько периодов правила перебирать самое большее. Защита от правил,
/// которые почти никогда не дают экземпляров.
const MAX_PERIODS: u32 = 200_000;

/// Экземпляр события в заданном окне.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    /// Событие, которое показывать: исходное или изменённый экземпляр.
    pub event_id: Vec<u8>,
    /// Начало экземпляра повторяющегося события в формате `start` исходного
    /// (RECURRENCE-ID): по нему исключают экземпляр или изменяют его. Пусто
    /// у однократного события.
    pub recurrence_id: String,
    /// Начало и конец (Unix, мс). У события на весь день — полночи в поясе
    /// смотрящего.
    pub start_ms: i64,
    pub end_ms: i64,
    pub all_day: bool,
}

/// Местное время в поясе → момент UTC. Несуществующее время (перевод часов
/// вперёд) читается со смещением до перехода, как в RFC 5545: 02:30 в
/// пропущенном часе становится 03:30. Неоднозначное (перевод назад) — первое
/// из двух.
pub(crate) fn resolve(tz: Tz, local: NaiveDateTime) -> DateTime<Utc> {
    if let Some(dt) = tz.from_local_datetime(&local).earliest() {
        return dt.with_timezone(&Utc);
    }
    for hours in 1..=48 {
        if let Some(before) = tz
            .from_local_datetime(&(local - Duration::hours(hours)))
            .earliest()
        {
            let offset = before.offset().fix().local_minus_utc();
            return (local - Duration::seconds(i64::from(offset))).and_utc();
        }
    }
    local.and_utc()
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let first = NaiveDate::from_ymd_opt(year, month, 1).expect("valid month");
    let next = first + Months::new(1);
    (next - first).num_days() as u32
}

fn weekday_index(w: Weekday) -> u64 {
    u64::from(w.num_days_from_monday())
}

/// Даты-кандидаты одного периода правила, по возрастанию.
fn period_dates(rule: &Recurrence, start: NaiveDate, k: u32) -> Vec<NaiveDate> {
    let step = rule.interval() * k;
    let mut out = match rule.frequency {
        Frequency::Daily => start
            .checked_add_days(Days::new(u64::from(step)))
            .into_iter()
            .collect(),
        Frequency::Weekly => {
            let week = start - Days::new(weekday_index(start.weekday()));
            let Some(week) = week.checked_add_days(Days::new(7 * u64::from(step))) else {
                return Vec::new();
            };
            let days: Vec<Weekday> = if rule.by_day.is_empty() {
                vec![start.weekday()]
            } else {
                rule.by_day.iter().map(|d| d.weekday).collect()
            };
            days.into_iter()
                .filter_map(|w| week.checked_add_days(Days::new(weekday_index(w))))
                .collect()
        }
        Frequency::Monthly => {
            let first = NaiveDate::from_ymd_opt(start.year(), start.month(), 1).expect("valid");
            let Some(month) = first.checked_add_months(Months::new(step)) else {
                return Vec::new();
            };
            let (y, m) = (month.year(), month.month());
            let dim = days_in_month(y, m) as i32;
            let day = |d: i32| NaiveDate::from_ymd_opt(y, m, d as u32);
            if !rule.by_month_day.is_empty() {
                rule.by_month_day
                    .iter()
                    .filter_map(|&d| {
                        let d = if d > 0 { d } else { dim + d + 1 };
                        if (1..=dim).contains(&d) { day(d) } else { None }
                    })
                    .collect()
            } else if !rule.by_day.is_empty() {
                let mut v = Vec::new();
                for bd in &rule.by_day {
                    let all: Vec<NaiveDate> = (1..=dim)
                        .filter_map(day)
                        .filter(|d| d.weekday() == bd.weekday)
                        .collect();
                    match bd.ordinal {
                        0 => v.extend(all),
                        n if n > 0 => v.extend(all.get(n as usize - 1).copied()),
                        n => {
                            let i = all.len() as i32 + n;
                            if i >= 0 {
                                v.push(all[i as usize]);
                            }
                        }
                    }
                }
                v
            } else {
                day(start.day() as i32).into_iter().collect()
            }
        }
        Frequency::Yearly => start
            .year()
            .checked_add(step as i32)
            .and_then(|y| NaiveDate::from_ymd_opt(y, start.month(), start.day()))
            .into_iter()
            .collect(),
    };
    out.sort();
    out.dedup();
    out
}

/// Местные начала экземпляров правила, начиная с `start`, пока не кончится
/// правило или начало не станет позже `limit`.
pub(crate) fn instances(
    rule: &Recurrence,
    start: NaiveDateTime,
    all_day: bool,
    limit: NaiveDateTime,
) -> Vec<NaiveDateTime> {
    let until = parse_when(&rule.until);
    let mut out = Vec::new();
    let mut produced = 0u32;
    for k in 0..MAX_PERIODS {
        let dates = period_dates(rule, start.date(), k);
        // Период целиком позже предела — дальше только позже.
        if dates
            .first()
            .is_some_and(|first| first.and_time(start.time()) > limit)
        {
            return out;
        }
        for date in dates {
            let at = date.and_time(start.time());
            if at < start {
                continue;
            }
            let past_until = match until {
                Some(When::Date(u)) => date > u,
                Some(When::DateTime(u)) => {
                    if all_day {
                        date > u.date()
                    } else {
                        at > u
                    }
                }
                None => false,
            };
            if past_until || at > limit {
                return out;
            }
            out.push(at);
            produced += 1;
            if rule.count > 0 && produced >= rule.count {
                return out;
            }
        }
    }
    out
}

/// Пояс, в котором читать время события.
pub(crate) fn event_tz(event: &Event, viewer: Tz) -> Tz {
    if event.all_day || event.time_zone.is_empty() {
        viewer
    } else {
        event.time_zone.parse().unwrap_or(viewer)
    }
}

/// Длительность экземпляра: для событий со временем — точная (в абсолютном
/// времени), для событий на весь день — в днях.
enum Span {
    Exact(Duration),
    Days(u64),
}

fn span(event: &Event, tz: Tz) -> Option<Span> {
    let (s, e) = event.bounds().ok()?;
    Some(match (s, e) {
        (When::Date(s), When::Date(e)) => Span::Days((e - s).num_days().max(0) as u64),
        (s, e) => Span::Exact(resolve(tz, e.naive()) - resolve(tz, s.naive())),
    })
}

fn occurrence(
    event: &Event,
    tz: Tz,
    span: &Span,
    local_start: NaiveDateTime,
    recurrence_id: String,
) -> Occurrence {
    let start = resolve(tz, local_start);
    let end = match span {
        Span::Exact(d) => start + *d,
        Span::Days(n) => resolve(tz, local_start + Days::new(*n)),
    };
    Occurrence {
        event_id: event.event_id.clone(),
        recurrence_id,
        start_ms: start.timestamp_millis(),
        end_ms: end.timestamp_millis(),
        all_day: event.all_day,
    }
}

fn overlaps(o: &Occurrence, from_ms: i64, to_ms: i64) -> bool {
    if o.end_ms > o.start_ms {
        o.end_ms > from_ms && o.start_ms < to_ms
    } else {
        o.start_ms >= from_ms && o.start_ms < to_ms
    }
}

/// Экземпляры событий, пересекающие окно `[from_ms, to_ms)`, по возрастанию
/// начала. Удалённые и недействительные события пропускаются. Экземпляры из
/// `exdates` и заменённые изменёнными экземплярами не показываются; удалённый
/// изменённый экземпляр убирает свой экземпляр серии.
///
/// `viewer_time_zone` — пояс смотрящего: в нём читаются события на весь день
/// и события без пояса.
pub fn expand(
    events: &[Event],
    from_ms: i64,
    to_ms: i64,
    viewer_time_zone: &str,
) -> Result<Vec<Occurrence>, CalendarError> {
    let viewer = parse_tz(viewer_time_zone)?;
    // Экземпляры серий, заменённые изменёнными (или удалённые через них).
    let mut replaced: HashMap<&[u8], HashSet<NaiveDateTime>> = HashMap::new();
    for e in events {
        if e.recurring_event_id.is_empty() {
            continue;
        }
        if let Some(rid) = parse_when(&e.recurrence_id) {
            replaced
                .entry(e.recurring_event_id.as_slice())
                .or_default()
                .insert(rid.naive());
        }
    }
    // Запас по местному времени: смещения поясов меньше суток, длинные
    // события — до года.
    let limit = DateTime::from_timestamp_millis(to_ms)
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
        .naive_utc()
        + Duration::days(2);
    let mut out = Vec::new();
    for e in events {
        if e.deleted || e.validate().is_err() {
            continue;
        }
        let tz = event_tz(e, viewer);
        let Some(span) = span(e, tz) else { continue };
        let Ok((start, _)) = e.bounds() else { continue };
        let start = start.naive();
        match &e.recurrence {
            None => {
                let o = occurrence(e, tz, &span, start, e.recurrence_id.clone());
                if overlaps(&o, from_ms, to_ms) {
                    out.push(o);
                }
            }
            Some(rule) => {
                let excluded: HashSet<NaiveDateTime> = e
                    .exdates
                    .iter()
                    .filter_map(|x| parse_when(x))
                    .map(When::naive)
                    .chain(
                        replaced
                            .get(e.event_id.as_slice())
                            .into_iter()
                            .flatten()
                            .copied(),
                    )
                    .collect();
                for at in instances(rule, start, e.all_day, limit) {
                    if excluded.contains(&at) {
                        continue;
                    }
                    let rid = format_like(&e.start, e.all_day, at);
                    let o = occurrence(e, tz, &span, at, rid);
                    if overlaps(&o, from_ms, to_ms) {
                        out.push(o);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| {
        a.start_ms
            .cmp(&b.start_ms)
            .then(b.end_ms.cmp(&a.end_ms))
            .then(a.event_id.cmp(&b.event_id))
    });
    Ok(out)
}

/// Напоминание, которое пора поставить.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reminder {
    pub event_id: Vec<u8>,
    pub recurrence_id: String,
    /// Когда показать (Unix, мс).
    pub fire_at_ms: i64,
    /// Начало экземпляра (Unix, мс).
    pub start_ms: i64,
    pub minutes_before: u32,
}

/// Напоминания, которые срабатывают в `[from_ms, to_ms)`, по возрастанию.
pub fn reminders(
    events: &[Event],
    from_ms: i64,
    to_ms: i64,
    viewer_time_zone: &str,
) -> Result<Vec<Reminder>, CalendarError> {
    let max_before = events
        .iter()
        .flat_map(|e| e.reminder_minutes.iter().copied())
        .max()
        .unwrap_or(0);
    let horizon = to_ms.saturating_add(i64::from(max_before) * 60_000);
    let by_id: HashMap<&[u8], &Event> = events.iter().map(|e| (e.event_id.as_slice(), e)).collect();
    let mut out = Vec::new();
    for o in expand(events, from_ms, horizon, viewer_time_zone)? {
        let Some(e) = by_id.get(o.event_id.as_slice()) else {
            continue;
        };
        for &m in &e.reminder_minutes {
            let fire = o.start_ms - i64::from(m) * 60_000;
            if fire >= from_ms && fire < to_ms {
                out.push(Reminder {
                    event_id: o.event_id.clone(),
                    recurrence_id: o.recurrence_id.clone(),
                    fire_at_ms: fire,
                    start_ms: o.start_ms,
                    minutes_before: m,
                });
            }
        }
    }
    out.sort_by_key(|r| (r.fire_at_ms, r.start_ms));
    Ok(out)
}
