use chrono::{NaiveDate, TimeZone, Utc, Weekday};
use kivi_calendar::*;

const MOSCOW: &str = "Europe/Moscow";
const BERLIN: &str = "Europe/Berlin";

fn id(b: u8) -> Vec<u8> {
    vec![b; 16]
}

fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> i64 {
    Utc.with_ymd_and_hms(y, mo, d, h, mi, 0)
        .unwrap()
        .timestamp_millis()
}

fn event(n: u8, start: &str, end: &str, tz: &str) -> Event {
    Event {
        event_id: id(n),
        author_account_id: id(0xA0),
        title: format!("event {n}"),
        start: start.into(),
        end: end.into(),
        time_zone: tz.into(),
        ..Default::default()
    }
}

fn all_day(n: u8, start: &str, end: &str) -> Event {
    Event {
        all_day: true,
        ..event(n, start, end, "")
    }
}

fn rule(frequency: Frequency) -> Recurrence {
    Recurrence {
        frequency,
        interval: 1,
        by_day: vec![],
        by_month_day: vec![],
        count: 0,
        until: String::new(),
    }
}

fn day(weekday: Weekday, ordinal: i32) -> RecurrenceDay {
    RecurrenceDay { weekday, ordinal }
}

fn starts(occ: &[Occurrence]) -> Vec<i64> {
    occ.iter().map(|o| o.start_ms).collect()
}

fn rids(occ: &[Occurrence]) -> Vec<&str> {
    occ.iter().map(|o| o.recurrence_id.as_str()).collect()
}

// ---------- проверка ----------

#[test]
fn validate_accepts_plain_event() {
    event(1, "2026-12-02T10:00", "2026-12-02T10:30", MOSCOW)
        .validate()
        .unwrap();
    all_day(2, "2026-12-04", "2026-12-05").validate().unwrap();
}

#[test]
fn validate_rejects_bad_fields() {
    let ok = event(1, "2026-12-02T10:00", "2026-12-02T10:30", MOSCOW);
    let bad = [
        Event {
            event_id: vec![1; 8],
            ..ok.clone()
        },
        Event {
            title: "   ".into(),
            ..ok.clone()
        },
        Event {
            title: "x".repeat(201),
            ..ok.clone()
        },
        Event {
            start: "2026-12-02 10:00".into(),
            ..ok.clone()
        },
        Event {
            end: "2026-12-02T09:00".into(),
            ..ok.clone()
        },
        Event {
            time_zone: "Mars/Olympus".into(),
            ..ok.clone()
        },
        Event {
            reminder_minutes: vec![1, 2, 3, 4, 5, 6],
            ..ok.clone()
        },
        Event {
            all_day: true,
            start: "2026-12-02".into(),
            end: "2026-12-02".into(),
            time_zone: String::new(),
            ..ok.clone()
        },
        Event {
            all_day: true,
            start: "2026-12-02".into(),
            end: "2026-12-03".into(),
            ..ok.clone()
        },
        Event {
            recurrence: Some(Recurrence {
                count: 3,
                until: "2026-12-31".into(),
                ..rule(Frequency::Daily)
            }),
            ..ok.clone()
        },
        Event {
            recurrence: Some(Recurrence {
                by_day: vec![day(Weekday::Mon, 0)],
                ..rule(Frequency::Daily)
            }),
            ..ok.clone()
        },
        Event {
            recurrence: Some(Recurrence {
                by_day: vec![day(Weekday::Mon, 1)],
                ..rule(Frequency::Weekly)
            }),
            ..ok.clone()
        },
        Event {
            recurrence: Some(Recurrence {
                by_month_day: vec![0],
                ..rule(Frequency::Monthly)
            }),
            ..ok.clone()
        },
        Event {
            recurrence: Some(Recurrence {
                interval: 1000,
                ..rule(Frequency::Daily)
            }),
            ..ok.clone()
        },
        Event {
            recurring_event_id: id(9),
            recurrence_id: "nope".into(),
            ..ok.clone()
        },
    ];
    for (i, e) in bad.iter().enumerate() {
        assert!(e.validate().is_err(), "case {i} must be invalid");
    }
}

#[test]
fn deleted_event_needs_only_ids() {
    let e = Event {
        event_id: id(1),
        author_account_id: id(2),
        deleted: true,
        ..Default::default()
    };
    e.validate().unwrap();
}

#[test]
fn imported_event_may_come_without_title() {
    let e = Event {
        title: String::new(),
        source: EventSource::Imported,
        ..event(1, "2026-12-02T10:00", "2026-12-02T11:00", MOSCOW)
    };
    e.validate().unwrap();
}

// ---------- однократные события и пояса ----------

#[test]
fn single_event_in_zone() {
    let e = event(1, "2026-12-02T10:00", "2026-12-02T10:30", MOSCOW);
    let occ = expand(
        &[e],
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 3, 0, 0),
        "America/New_York",
    )
    .unwrap();
    assert_eq!(occ.len(), 1);
    assert_eq!(occ[0].start_ms, utc(2026, 12, 2, 7, 0));
    assert_eq!(occ[0].end_ms, utc(2026, 12, 2, 7, 30));
    assert_eq!(occ[0].recurrence_id, "");
}

#[test]
fn floating_event_follows_viewer() {
    let e = event(1, "2026-12-02T10:00", "2026-12-02T11:00", "");
    let msk = expand(
        std::slice::from_ref(&e),
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 3, 0, 0),
        MOSCOW,
    )
    .unwrap();
    let ber = expand(&[e], utc(2026, 12, 1, 0, 0), utc(2026, 12, 3, 0, 0), BERLIN).unwrap();
    assert_eq!(msk[0].start_ms, utc(2026, 12, 2, 7, 0));
    assert_eq!(ber[0].start_ms, utc(2026, 12, 2, 9, 0));
}

#[test]
fn all_day_spans_viewer_midnights() {
    let e = all_day(1, "2026-12-04", "2026-12-06");
    let occ = expand(
        &[e],
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 10, 0, 0),
        MOSCOW,
    )
    .unwrap();
    assert_eq!(occ[0].start_ms, utc(2026, 12, 3, 21, 0));
    assert_eq!(occ[0].end_ms, utc(2026, 12, 5, 21, 0));
    assert!(occ[0].all_day);
}

#[test]
fn window_includes_overlapping_and_excludes_touching() {
    let e = event(1, "2026-12-02T10:00", "2026-12-02T11:00", "UTC");
    let events = [e];
    assert_eq!(
        expand(
            &events,
            utc(2026, 12, 2, 10, 30),
            utc(2026, 12, 2, 12, 0),
            "UTC"
        )
        .unwrap()
        .len(),
        1
    );
    assert!(
        expand(
            &events,
            utc(2026, 12, 2, 11, 0),
            utc(2026, 12, 2, 12, 0),
            "UTC"
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        expand(
            &events,
            utc(2026, 12, 2, 9, 0),
            utc(2026, 12, 2, 10, 0),
            "UTC"
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn deleted_and_invalid_events_are_skipped() {
    let a = Event {
        deleted: true,
        ..event(1, "2026-12-02T10:00", "2026-12-02T11:00", "UTC")
    };
    let b = Event {
        title: String::new(),
        ..event(2, "2026-12-02T10:00", "2026-12-02T11:00", "UTC")
    };
    assert!(
        expand(
            &[a, b],
            utc(2026, 12, 1, 0, 0),
            utc(2026, 12, 3, 0, 0),
            "UTC"
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn unknown_viewer_zone_is_an_error() {
    assert!(expand(&[], 0, 1, "Nowhere/City").is_err());
}

// ---------- переходы времени ----------

#[test]
fn weekly_keeps_local_time_across_dst() {
    // Берлин переходит на летнее время 28.03.2027: 10:00 — это 09:00 UTC
    // зимой и 08:00 UTC летом.
    let e = Event {
        recurrence: Some(rule(Frequency::Weekly)),
        ..event(1, "2027-03-15T10:00", "2027-03-15T11:00", BERLIN)
    };
    let occ = expand(&[e], utc(2027, 3, 14, 0, 0), utc(2027, 4, 6, 0, 0), MOSCOW).unwrap();
    assert_eq!(
        starts(&occ),
        vec![
            utc(2027, 3, 15, 9, 0),
            utc(2027, 3, 22, 9, 0),
            utc(2027, 3, 29, 8, 0),
            utc(2027, 4, 5, 8, 0)
        ]
    );
    assert!(occ.iter().all(|o| o.end_ms - o.start_ms == 3_600_000));
    assert_eq!(rids(&occ)[2], "2027-03-29T10:00");
}

#[test]
fn time_in_spring_gap_moves_forward() {
    // 02:30 28.03.2027 в Берлине не существует: читается со смещением до
    // перехода (+1), то есть 01:30 UTC = 03:30 летнего.
    let e = event(1, "2027-03-28T02:30", "2027-03-28T03:30", BERLIN);
    let occ = expand(&[e], utc(2027, 3, 27, 0, 0), utc(2027, 3, 29, 0, 0), "UTC").unwrap();
    assert_eq!(occ[0].start_ms, utc(2027, 3, 28, 1, 30));
    assert_eq!(occ[0].end_ms, utc(2027, 3, 28, 1, 30));
}

#[test]
fn ambiguous_autumn_time_takes_first() {
    // 02:30 25.10.2026 в Берлине бывает дважды; берём первое (летнее, +2).
    let e = event(1, "2026-10-25T02:30", "2026-10-25T04:00", BERLIN);
    let occ = expand(
        &[e],
        utc(2026, 10, 24, 0, 0),
        utc(2026, 10, 26, 0, 0),
        "UTC",
    )
    .unwrap();
    assert_eq!(occ[0].start_ms, utc(2026, 10, 25, 0, 30));
    assert_eq!(occ[0].end_ms, utc(2026, 10, 25, 3, 0));
}

#[test]
fn daily_event_across_autumn_transition() {
    let e = Event {
        recurrence: Some(Recurrence {
            count: 3,
            ..rule(Frequency::Daily)
        }),
        ..event(1, "2026-10-24T09:00", "2026-10-24T09:15", BERLIN)
    };
    let occ = expand(&[e], utc(2026, 10, 1, 0, 0), utc(2026, 11, 1, 0, 0), "UTC").unwrap();
    assert_eq!(
        starts(&occ),
        vec![
            utc(2026, 10, 24, 7, 0),
            utc(2026, 10, 25, 8, 0),
            utc(2026, 10, 26, 8, 0)
        ]
    );
}

// ---------- правила ----------

#[test]
fn weekly_by_days_with_interval_and_until() {
    // Каждые две недели по пн и ср, до 31.12.2026 включительно.
    let e = Event {
        recurrence: Some(Recurrence {
            interval: 2,
            by_day: vec![day(Weekday::Wed, 0), day(Weekday::Mon, 0)],
            until: "2026-12-30".into(),
            ..rule(Frequency::Weekly)
        }),
        ..event(1, "2026-12-02T10:00", "2026-12-02T10:30", MOSCOW)
    };
    let occ = expand(&[e], utc(2026, 11, 1, 0, 0), utc(2027, 2, 1, 0, 0), MOSCOW).unwrap();
    // Неделя 30.11 (пн 30.11 раньше начала), 14.12, 28.12.
    assert_eq!(
        rids(&occ),
        vec![
            "2026-12-02T10:00",
            "2026-12-14T10:00",
            "2026-12-16T10:00",
            "2026-12-28T10:00",
            "2026-12-30T10:00"
        ]
    );
}

#[test]
fn until_with_time_is_inclusive() {
    let e = Event {
        recurrence: Some(Recurrence {
            until: "2026-12-04T10:00".into(),
            ..rule(Frequency::Daily)
        }),
        ..event(1, "2026-12-02T10:00", "2026-12-02T10:30", MOSCOW)
    };
    let occ = expand(
        &[e],
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 31, 0, 0),
        MOSCOW,
    )
    .unwrap();
    assert_eq!(occ.len(), 3);
}

#[test]
fn monthly_last_friday_and_second_tuesday() {
    let e = Event {
        recurrence: Some(Recurrence {
            by_day: vec![day(Weekday::Fri, -1), day(Weekday::Tue, 2)],
            count: 4,
            ..rule(Frequency::Monthly)
        }),
        ..event(1, "2026-12-01T18:00", "2026-12-01T19:00", MOSCOW)
    };
    let occ = expand(&[e], utc(2026, 11, 1, 0, 0), utc(2027, 6, 1, 0, 0), MOSCOW).unwrap();
    assert_eq!(
        rids(&occ),
        vec![
            "2026-12-08T18:00",
            "2026-12-25T18:00",
            "2027-01-12T18:00",
            "2027-01-29T18:00"
        ]
    );
}

#[test]
fn monthly_on_31st_skips_short_months_and_last_day_works() {
    let on31 = Event {
        recurrence: Some(Recurrence {
            count: 3,
            ..rule(Frequency::Monthly)
        }),
        ..all_day(1, "2027-01-31", "2027-02-01")
    };
    let last = Event {
        recurrence: Some(Recurrence {
            by_month_day: vec![-1],
            count: 3,
            ..rule(Frequency::Monthly)
        }),
        ..all_day(2, "2027-01-31", "2027-02-01")
    };
    let from = utc(2027, 1, 1, 0, 0);
    let to = utc(2028, 1, 1, 0, 0);
    let a = expand(&[on31], from, to, "UTC").unwrap();
    let b = expand(&[last], from, to, "UTC").unwrap();
    assert_eq!(rids(&a), vec!["2027-01-31", "2027-03-31", "2027-05-31"]);
    assert_eq!(rids(&b), vec!["2027-01-31", "2027-02-28", "2027-03-31"]);
}

#[test]
fn yearly_feb_29_only_in_leap_years() {
    let e = Event {
        recurrence: Some(Recurrence {
            count: 2,
            ..rule(Frequency::Yearly)
        }),
        ..all_day(1, "2024-02-29", "2024-03-01")
    };
    let occ = expand(&[e], utc(2024, 1, 1, 0, 0), utc(2033, 1, 1, 0, 0), "UTC").unwrap();
    assert_eq!(rids(&occ), vec!["2024-02-29", "2028-02-29"]);
}

#[test]
fn old_series_expands_into_late_window() {
    let e = Event {
        recurrence: Some(rule(Frequency::Daily)),
        ..event(1, "2000-01-01T08:00", "2000-01-01T08:30", "UTC")
    };
    let occ = expand(&[e], utc(2026, 12, 2, 0, 0), utc(2026, 12, 3, 0, 0), "UTC").unwrap();
    assert_eq!(starts(&occ), vec![utc(2026, 12, 2, 8, 0)]);
}

#[test]
fn exdates_and_overrides() {
    let master = Event {
        recurrence: Some(Recurrence {
            count: 5,
            ..rule(Frequency::Daily)
        }),
        exdates: vec!["2026-12-03T10:00".into()],
        ..event(1, "2026-12-01T10:00", "2026-12-01T11:00", "UTC")
    };
    // 04.12 перенесено на 15:00, 05.12 отменено удалённым экземпляром.
    let moved = Event {
        recurring_event_id: id(1),
        recurrence_id: "2026-12-04T10:00".into(),
        ..event(2, "2026-12-04T15:00", "2026-12-04T16:00", "UTC")
    };
    let cancelled = Event {
        recurring_event_id: id(1),
        recurrence_id: "2026-12-05T10:00".into(),
        deleted: true,
        ..event(3, "2026-12-05T10:00", "2026-12-05T11:00", "UTC")
    };
    let occ = expand(
        &[master, moved, cancelled],
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 10, 0, 0),
        "UTC",
    )
    .unwrap();
    assert_eq!(
        starts(&occ),
        vec![
            utc(2026, 12, 1, 10, 0),
            utc(2026, 12, 2, 10, 0),
            utc(2026, 12, 4, 15, 0)
        ]
    );
    assert_eq!(occ[2].event_id, id(2));
    assert_eq!(occ[2].recurrence_id, "2026-12-04T10:00");
}

// ---------- напоминания ----------

#[test]
fn reminders_in_window() {
    let e = Event {
        recurrence: Some(rule(Frequency::Daily)),
        reminder_minutes: vec![10, 60 * 24],
        ..event(1, "2026-12-02T10:00", "2026-12-02T10:30", "UTC")
    };
    let r = reminders(&[e], utc(2026, 12, 2, 0, 0), utc(2026, 12, 3, 0, 0), "UTC").unwrap();
    let fire: Vec<i64> = r.iter().map(|r| r.fire_at_ms).collect();
    assert_eq!(fire, vec![utc(2026, 12, 2, 9, 50), utc(2026, 12, 2, 10, 0)]);
    assert_eq!(r[1].minutes_before, 60 * 24);
    assert_eq!(r[1].recurrence_id, "2026-12-03T10:00");
}

// ---------- занятость ----------

#[test]
fn free_busy_window_starts_on_monday() {
    // Среда 02.12.2026, 12:00 по Москве.
    let (s, e) = free_busy_window(utc(2026, 12, 2, 9, 0), MOSCOW).unwrap();
    assert_eq!(s, utc(2026, 11, 29, 21, 0));
    assert_eq!(e, utc(2027, 1, 24, 21, 0));
    // Воскресенье поздно вечером — ещё та же неделя.
    let (s2, _) = free_busy_window(utc(2026, 12, 6, 20, 59), MOSCOW).unwrap();
    assert_eq!(s2, s);
}

#[test]
fn free_busy_rounds_merges_and_hides_all_day() {
    let events = vec![
        event(1, "2026-12-02T10:05", "2026-12-02T10:20", "UTC"), // 10:00–10:30
        event(2, "2026-12-02T10:25", "2026-12-02T11:00", "UTC"), // сливается
        event(3, "2026-12-02T11:00", "2026-12-02T11:10", "UTC"), // стык — тоже
        event(4, "2026-12-02T13:00", "2026-12-02T13:00", "UTC"), // без длительности
        all_day(5, "2026-12-03", "2026-12-04"),
        event(6, "2026-12-03T23:50", "2026-12-04T00:40", "UTC"), // обрезается окном
    ];
    let busy = free_busy(
        &events,
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 4, 0, 0),
        "UTC",
    )
    .unwrap();
    assert_eq!(
        busy,
        vec![
            BusyInterval {
                start_ms: utc(2026, 12, 2, 10, 0),
                end_ms: utc(2026, 12, 2, 11, 15)
            },
            BusyInterval {
                start_ms: utc(2026, 12, 3, 23, 45),
                end_ms: utc(2026, 12, 4, 0, 0)
            },
        ]
    );
}

#[test]
fn free_busy_hides_details_of_recurring_events() {
    let e = Event {
        recurrence: Some(Recurrence {
            by_day: vec![day(Weekday::Mon, 0), day(Weekday::Wed, 0)],
            ..rule(Frequency::Weekly)
        }),
        ..event(1, "2026-11-30T10:00", "2026-11-30T10:30", MOSCOW)
    };
    let (s, end) = free_busy_window(utc(2026, 12, 2, 9, 0), MOSCOW).unwrap();
    let busy = free_busy(&[e], s, end, MOSCOW).unwrap();
    assert_eq!(busy.len(), 16);
    assert!(busy.iter().all(|b| b.start_ms % FREE_BUSY_STEP_MS == 0));
}

// ---------- порядок и права ----------

#[test]
fn version_steps() {
    assert_eq!(version_step(4, 5), VersionStep::Apply);
    assert_eq!(version_step(4, 4), VersionStep::Stale);
    assert_eq!(version_step(4, 2), VersionStep::Stale);
    assert_eq!(version_step(4, 7), VersionStep::Gap);
    assert_eq!(version_step(0, 1), VersionStep::Apply);
}

#[test]
fn participant_changes_only_own_events() {
    let me = id(0xA0);
    let mine = event(1, "2026-12-02T10:00", "2026-12-02T11:00", MOSCOW);
    let owners = Event {
        author_account_id: id(0xB0),
        ..mine.clone()
    };
    let full = Some(AccessLevel::Full);

    assert_eq!(
        check_participant_change(&me, full, None, None, &mine),
        Ok(())
    );
    assert_eq!(
        check_participant_change(&me, full, Some(&mine), None, &mine),
        Ok(())
    );
    assert_eq!(
        check_participant_change(&me, Some(AccessLevel::FreeBusy), None, None, &mine),
        Err(RejectReason::NoAccess)
    );
    assert_eq!(
        check_participant_change(&me, None, None, None, &mine),
        Err(RejectReason::NoAccess)
    );
    assert_eq!(
        check_participant_change(&me, full, Some(&owners), None, &mine),
        Err(RejectReason::NotAuthor)
    );
    assert_eq!(
        check_participant_change(&id(0xC0), full, None, None, &mine),
        Err(RejectReason::NotAuthor)
    );
    let imported = Event {
        source: EventSource::Imported,
        ..mine.clone()
    };
    assert_eq!(
        check_participant_change(&me, full, None, None, &imported),
        Err(RejectReason::Invalid)
    );

    // Изменённый экземпляр чужой серии нельзя.
    let instance = Event {
        event_id: id(2),
        recurring_event_id: id(1),
        recurrence_id: "2026-12-09T10:00".into(),
        ..mine.clone()
    };
    let owner_series = Event {
        recurrence: Some(rule(Frequency::Weekly)),
        ..owners
    };
    assert_eq!(
        check_participant_change(&me, full, None, Some(&owner_series), &instance),
        Err(RejectReason::NotAuthor)
    );
}

#[test]
fn owner_edit_keeps_author_and_notifies() {
    let owner = id(0xB0);
    let participant_event = event(1, "2026-12-02T10:00", "2026-12-02T11:00", MOSCOW);
    let edited = Event {
        title: "Перенесено".into(),
        ..participant_event.clone()
    };
    let r = prepare_owner_edit(Some(&participant_event), edited, &owner);
    assert!(r.notify_author);
    assert_eq!(r.event.author_account_id, id(0xA0));
    assert_eq!(r.event.last_editor_account_id, owner);

    let fresh = Event {
        author_account_id: vec![],
        ..event(2, "2026-12-02T10:00", "2026-12-02T11:00", MOSCOW)
    };
    let r = prepare_owner_edit(None, fresh, &owner);
    assert!(!r.notify_author);
    assert_eq!(r.event.author_account_id, owner);
}

#[test]
fn redaction_for_participants() {
    let e = Event {
        source: EventSource::Imported,
        location: "Офис".into(),
        note: "секрет".into(),
        attendee_account_ids: vec![id(7)],
        reminder_minutes: vec![10],
        ..event(1, "2026-12-02T10:00", "2026-12-02T11:00", MOSCOW)
    };
    let hidden = redact_for_participant(&e, false);
    assert!(hidden.title.is_empty() && hidden.location.is_empty() && hidden.note.is_empty());
    assert!(hidden.attendee_account_ids.is_empty() && hidden.reminder_minutes.is_empty());
    hidden.validate().unwrap();
    let shown = redact_for_participant(&e, true);
    assert_eq!(shown.title, e.title);
    assert!(shown.reminder_minutes.is_empty());
}

// ---------- правка серий ----------

#[test]
fn exclude_one_occurrence() {
    let e = Event {
        recurrence: Some(rule(Frequency::Daily)),
        ..event(1, "2026-12-01T10:00", "2026-12-01T11:00", "UTC")
    };
    let e2 = exclude_occurrence(&e, "2026-12-02T10:00").unwrap();
    let e2 = exclude_occurrence(&e2, "2026-12-02T10:00").unwrap();
    assert_eq!(e2.exdates, vec!["2026-12-02T10:00".to_string()]);
    let occ = expand(&[e2], utc(2026, 12, 1, 0, 0), utc(2026, 12, 4, 0, 0), "UTC").unwrap();
    assert_eq!(rids(&occ), vec!["2026-12-01T10:00", "2026-12-03T10:00"]);
    assert!(
        exclude_occurrence(
            &event(2, "2026-12-01T10:00", "2026-12-01T11:00", "UTC"),
            "2026-12-01T10:00"
        )
        .is_err()
    );
}

#[test]
fn split_unbounded_series() {
    let e = Event {
        recurrence: Some(rule(Frequency::Daily)),
        exdates: vec!["2026-12-02T10:00".into(), "2026-12-05T10:00".into()],
        ..event(1, "2026-12-01T10:00", "2026-12-01T11:00", "UTC")
    };
    let s = split_series(&e, "2026-12-04T10:00", &id(9)).unwrap();
    let head = s.head.unwrap();
    assert_eq!(
        head.recurrence.as_ref().unwrap().until,
        "2026-12-04T09:59:59"
    );
    assert_eq!(head.exdates, vec!["2026-12-02T10:00".to_string()]);
    assert_eq!(s.tail.event_id, id(9));
    assert_eq!(s.tail.start, "2026-12-04T10:00");
    assert_eq!(s.tail.end, "2026-12-04T11:00");
    assert_eq!(s.tail.exdates, vec!["2026-12-05T10:00".to_string()]);
    head.validate().unwrap();
    s.tail.validate().unwrap();

    let both = expand(
        &[head, s.tail],
        utc(2026, 12, 1, 0, 0),
        utc(2026, 12, 8, 0, 0),
        "UTC",
    )
    .unwrap();
    assert_eq!(
        rids(&both),
        vec![
            "2026-12-01T10:00",
            "2026-12-03T10:00",
            "2026-12-04T10:00",
            "2026-12-06T10:00",
            "2026-12-07T10:00"
        ]
    );
}

#[test]
fn split_counted_series_and_first_instance() {
    let e = Event {
        recurrence: Some(Recurrence {
            count: 5,
            ..rule(Frequency::Weekly)
        }),
        ..all_day(1, "2026-12-07", "2026-12-08")
    };
    let s = split_series(&e, "2026-12-21", &id(9)).unwrap();
    assert_eq!(s.head.unwrap().recurrence.unwrap().count, 2);
    assert_eq!(s.tail.recurrence.as_ref().unwrap().count, 3);
    assert_eq!(s.tail.start, "2026-12-21");
    assert_eq!(s.tail.end, "2026-12-22");

    let first = split_series(&e, "2026-12-07", &id(9)).unwrap();
    assert!(first.head.is_none());
    assert_eq!(first.tail.recurrence.unwrap().count, 5);

    assert!(split_series(&e, "2026-12-08", &id(9)).is_err());
}

#[test]
fn split_all_day_until() {
    let e = Event {
        recurrence: Some(rule(Frequency::Daily)),
        ..all_day(1, "2026-12-01", "2026-12-02")
    };
    let s = split_series(&e, "2026-12-03", &id(9)).unwrap();
    assert_eq!(s.head.unwrap().recurrence.unwrap().until, "2026-12-02");
    let _ = NaiveDate::from_ymd_opt(2026, 12, 2);
}
