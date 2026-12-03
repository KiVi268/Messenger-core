//! Порядок изменений, права и правка серий (ADR-0019, пп. 3–4).

use chrono::{Days, Duration};

use crate::CalendarError;
use crate::expand::instances;
use crate::model::{AccessLevel, Event, EventSource, ID_LEN, When, format_like, parse_when};

/// Что делать с изменением, пришедшим с версией календаря `incoming`, если
/// у получателя последняя применённая — `known`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionStep {
    /// Следующая по порядку: применить.
    Apply,
    /// Уже применена (повтор доставки): пропустить.
    Stale,
    /// Пропуск версий: отправить `CalendarResyncRequest` и ждать снимок.
    Gap,
}

pub fn version_step(known: u64, incoming: u64) -> VersionStep {
    if incoming <= known {
        VersionStep::Stale
    } else if incoming == known + 1 {
        VersionStep::Apply
    } else {
        VersionStep::Gap
    }
}

/// Почему основное устройство отклоняет изменение участника.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    NoAccess,
    NotAuthor,
    Invalid,
}

/// Проверка изменения от участника на основном устройстве владельца.
///
/// - `level` — уровень доступа отправителя (`None` — не участник или не
///   принял приглашение);
/// - `existing` — событие с тем же `event_id` у владельца;
/// - `series_master` — исходное событие серии, если `change` — изменённый
///   экземпляр.
///
/// Участник с полным доступом создаёт, правит и удаляет только свои события
/// и экземпляры своих серий.
pub fn check_participant_change(
    sender_account_id: &[u8],
    level: Option<AccessLevel>,
    existing: Option<&Event>,
    series_master: Option<&Event>,
    change: &Event,
) -> Result<(), RejectReason> {
    if level != Some(AccessLevel::Full) {
        return Err(RejectReason::NoAccess);
    }
    if change.validate().is_err() || change.source != EventSource::Kivi {
        return Err(RejectReason::Invalid);
    }
    if change.author_account_id != sender_account_id {
        return Err(RejectReason::NotAuthor);
    }
    if existing.is_some_and(|e| e.author_account_id != sender_account_id) {
        return Err(RejectReason::NotAuthor);
    }
    if !change.recurring_event_id.is_empty()
        && series_master.is_none_or(|m| m.author_account_id != sender_account_id)
    {
        return Err(RejectReason::NotAuthor);
    }
    Ok(())
}

/// Правка владельцем.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerEdit {
    /// Событие для раздачи: автор прежний, `last_editor` — владелец.
    pub event: Event,
    /// Событие создал участник: отправить ему копию с `urgent = true`, он
    /// увидит «владелец изменил ваше событие».
    pub notify_author: bool,
}

/// Готовит правку или удаление события владельцем (ADR-0019, п. 4). Новое
/// событие владельца получает его как автора.
pub fn prepare_owner_edit(
    existing: Option<&Event>,
    edited: Event,
    owner_account_id: &[u8],
) -> OwnerEdit {
    let author = existing
        .map(|e| e.author_account_id.clone())
        .unwrap_or_else(|| owner_account_id.to_vec());
    let notify_author = author != owner_account_id;
    OwnerEdit {
        event: Event {
            author_account_id: author,
            last_editor_account_id: owner_account_id.to_vec(),
            ..edited
        },
        notify_author,
    }
}

/// Копия события для участника: без чужих напоминаний и, если владелец не
/// включил «Показывать детали», импортированное — без названия, места,
/// заметки и участников (ADR-0019, пп. 4, 7).
pub fn redact_for_participant(event: &Event, share_imported_details: bool) -> Event {
    let mut e = event.clone();
    e.reminder_minutes.clear();
    if e.source == EventSource::Imported && !share_imported_details {
        e.title.clear();
        e.location.clear();
        e.note.clear();
        e.attendee_account_ids.clear();
    }
    e
}

fn invalid(msg: &str) -> CalendarError {
    CalendarError::Invalid(msg.into())
}

/// Убрать один экземпляр серии («удалить только это»): добавить его в
/// `exdates`.
pub fn exclude_occurrence(event: &Event, recurrence_id: &str) -> Result<Event, CalendarError> {
    if event.recurrence.is_none() {
        return Err(invalid("event is not recurring"));
    }
    let rid = parse_when(recurrence_id).ok_or_else(|| invalid("bad recurrence_id"))?;
    let mut e = event.clone();
    if !e
        .exdates
        .iter()
        .any(|x| parse_when(x).map(When::naive) == Some(rid.naive()))
    {
        e.exdates.push(recurrence_id.to_owned());
    }
    Ok(e)
}

/// Серия, разрезанная на экземпляре («это и следующие»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeriesSplit {
    /// Исходная серия, которая теперь кончается до экземпляра. `None` —
    /// экземпляр первый, от серии ничего не остаётся: её удалить.
    pub head: Option<Event>,
    /// Новая серия с этого экземпляра: новый `event_id`, то же правило,
    /// `count` уменьшен на прошедшие экземпляры. Её правят как обычное
    /// событие («изменить это и следующие») или не сохраняют («удалить это и
    /// следующие»).
    pub tail: Event,
}

/// Разрезать серию на экземпляре `recurrence_id`.
pub fn split_series(
    event: &Event,
    recurrence_id: &str,
    new_event_id: &[u8],
) -> Result<SeriesSplit, CalendarError> {
    let rule = event
        .recurrence
        .as_ref()
        .ok_or_else(|| invalid("event is not recurring"))?;
    if new_event_id.len() != ID_LEN {
        return Err(invalid("new_event_id must be 16 bytes"));
    }
    let at = parse_when(recurrence_id)
        .ok_or_else(|| invalid("bad recurrence_id"))?
        .naive();
    let (start, end) = event.bounds()?;
    let (start, end) = (start.naive(), end.naive());
    let all = instances(rule, start, event.all_day, at);
    if all.last() != Some(&at) {
        return Err(invalid("recurrence_id is not an instance of the series"));
    }
    let before = (all.len() - 1) as u32;

    let head = (before > 0).then(|| {
        let mut head = event.clone();
        let mut r = rule.clone();
        if r.count > 0 {
            r.count = before;
        } else {
            r.until = if event.all_day {
                format_like(&event.start, true, at - Days::new(1))
            } else {
                (at - Duration::seconds(1))
                    .format("%Y-%m-%dT%H:%M:%S")
                    .to_string()
            };
        }
        head.recurrence = Some(r);
        head.exdates
            .retain(|x| parse_when(x).is_some_and(|w| w.naive() < at));
        head.version = 0;
        head
    });

    let mut tail = event.clone();
    tail.event_id = new_event_id.to_vec();
    tail.start = format_like(&event.start, event.all_day, at);
    tail.end = format_like(&event.end, event.all_day, at + (end - start));
    if let Some(r) = tail.recurrence.as_mut() {
        if r.count > 0 {
            r.count -= before;
        }
    }
    tail.exdates
        .retain(|x| parse_when(x).is_some_and(|w| w.naive() >= at));
    tail.version = 0;
    Ok(SeriesSplit { head, tail })
}
