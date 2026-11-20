//! When a deployment may be started: periods in which nothing is deployed,
//! and the hours of the week in which deployments are let through
//! (SPEC §19). Pure: the time is passed in.
//!
//! Both are set on a node and hold for it and everything below it. They
//! only ever narrow: a period set anywhere above a node holds for the
//! node, and where several nodes on the way up each say in which hours
//! deployments are let through, it must be within the hours of each.

use time::{Duration, OffsetDateTime};

/// One thing set on a node about when deployments happen there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Window {
    /// Nothing is deployed from `from` until `to`.
    Freeze {
        from: OffsetDateTime,
        to: OffsetDateTime,
    },
    /// Deployments are let through on these days of the week (1 for
    /// Monday to 7 for Sunday) from one minute of the day to another, by
    /// a clock that is `offset_minutes` ahead of UTC. A range that ends
    /// before it starts runs past midnight, and belongs to the day it
    /// starts on.
    Hours {
        days: Vec<u8>,
        from_minute: u16,
        to_minute: u16,
        offset_minutes: i16,
    },
}

const DAY: u16 = 24 * 60;

impl Window {
    /// Whether it says something that can be held to.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Window::Freeze { from, to } => {
                if to <= from {
                    return Err("a period ends after it begins".to_owned());
                }
                if *to - *from > Duration::days(366) {
                    return Err("a period is at most a year".to_owned());
                }
                Ok(())
            }
            Window::Hours {
                days,
                from_minute,
                to_minute,
                offset_minutes,
            } => {
                let mut seen = [false; 8];
                for &day in days {
                    if !(1..=7).contains(&day)
                        || std::mem::replace(&mut seen[usize::from(day)], true)
                    {
                        return Err("days are 1 (Monday) to 7 (Sunday), each once".to_owned());
                    }
                }
                if days.is_empty() {
                    return Err("at least one day of the week".to_owned());
                }
                if *from_minute >= DAY || *to_minute >= DAY || from_minute == to_minute {
                    return Err("a time of day is 00:00 to 23:59, and the two differ".to_owned());
                }
                if !(-14 * 60..=14 * 60).contains(offset_minutes) {
                    return Err("a clock is at most fourteen hours from UTC".to_owned());
                }
                Ok(())
            }
        }
    }

    /// For a period: whether `now` is in it. For hours: whether `now` is
    /// within them.
    #[must_use]
    pub fn covers(&self, now: OffsetDateTime) -> bool {
        match self {
            Window::Freeze { from, to } => *from <= now && now < *to,
            Window::Hours {
                days,
                from_minute,
                to_minute,
                offset_minutes,
            } => {
                let local = now + Duration::minutes(i64::from(*offset_minutes));
                let minute = u16::from(local.hour()) * 60 + u16::from(local.minute());
                let today = local.weekday().number_from_monday();
                let yesterday = if today == 1 { 7 } else { today - 1 };
                if from_minute < to_minute {
                    days.contains(&today) && (*from_minute..*to_minute).contains(&minute)
                } else {
                    // Past midnight: the late part of its own day, or the
                    // early part of the day after.
                    days.contains(&today) && minute >= *from_minute
                        || days.contains(&yesterday) && minute < *to_minute
                }
            }
        }
    }
}

/// Why a deployment is not started now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held<K> {
    /// A period in which nothing is deployed, set at this place, until then.
    Frozen { at: K, until: OffsetDateTime },
    /// Outside the hours in which this place lets deployments through.
    OutsideHours { at: K },
}

/// Whether a deployment may be started at `now`, given what is set at
/// each place that holds for it: the node itself first, then every node
/// above it. `None`: it may.
#[must_use]
pub fn held<K: Copy>(places: &[(K, Vec<Window>)], now: OffsetDateTime) -> Option<Held<K>> {
    // A period first: it says until when.
    for (place, windows) in places {
        let until = windows
            .iter()
            .filter(|window| window.covers(now))
            .filter_map(|window| match window {
                Window::Freeze { to, .. } => Some(*to),
                Window::Hours { .. } => None,
            })
            .max();
        if let Some(until) = until {
            return Some(Held::Frozen { at: *place, until });
        }
    }
    for (place, windows) in places {
        let mut hours = windows
            .iter()
            .filter(|window| matches!(window, Window::Hours { .. }))
            .peekable();
        if hours.peek().is_some() && !hours.any(|window| window.covers(now)) {
            return Some(Held::OutsideHours { at: *place });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn hours(days: &[u8], from: (u16, u16), to: (u16, u16), offset: i16) -> Window {
        Window::Hours {
            days: days.to_vec(),
            from_minute: from.0 * 60 + from.1,
            to_minute: to.0 * 60 + to.1,
            offset_minutes: offset,
        }
    }

    #[test]
    fn a_period_holds_from_its_first_moment_to_just_before_its_last() {
        let freeze = Window::Freeze {
            from: datetime!(2026-11-27 00:00 UTC),
            to: datetime!(2026-11-30 08:00 UTC),
        };
        assert_eq!(freeze.validate(), Ok(()));
        assert!(!freeze.covers(datetime!(2026-11-26 23:59:59 UTC)));
        assert!(freeze.covers(datetime!(2026-11-27 00:00 UTC)));
        assert!(freeze.covers(datetime!(2026-11-30 07:59:59 UTC)));
        assert!(!freeze.covers(datetime!(2026-11-30 08:00 UTC)));
        let backwards = Window::Freeze {
            from: datetime!(2026-11-30 08:00 UTC),
            to: datetime!(2026-11-27 00:00 UTC),
        };
        assert!(backwards.validate().is_err());
        let endless = Window::Freeze {
            from: datetime!(2026-01-01 00:00 UTC),
            to: datetime!(2028-01-01 00:00 UTC),
        };
        assert!(endless.validate().is_err());
    }

    #[test]
    fn hours_are_by_the_clock_they_were_set_by() {
        // Weekdays nine to five, by a clock eight hours ahead of UTC.
        let office = hours(&[1, 2, 3, 4, 5], (9, 0), (17, 0), 8 * 60);
        assert_eq!(office.validate(), Ok(()));
        // 2026-11-20 is a Friday.
        assert!(
            office.covers(datetime!(2026-11-20 01:00 UTC)),
            "09:00 there"
        );
        assert!(
            !office.covers(datetime!(2026-11-20 00:59 UTC)),
            "08:59 there"
        );
        assert!(
            office.covers(datetime!(2026-11-20 08:59 UTC)),
            "16:59 there"
        );
        assert!(
            !office.covers(datetime!(2026-11-20 09:00 UTC)),
            "17:00 there"
        );
        // Friday evening in UTC is Saturday morning there.
        assert!(!office.covers(datetime!(2026-11-20 20:00 UTC)));
        // Late on Sunday in UTC it is Monday there, and not yet nine.
        assert!(
            !office.covers(datetime!(2026-11-22 23:30 UTC)),
            "07:30 on Monday there"
        );
        assert!(
            office.covers(datetime!(2026-11-23 01:30 UTC)),
            "09:30 on Monday there"
        );
        // A clock behind UTC: Friday afternoon there is Friday night in UTC.
        let west = hours(&[5], (9, 0), (17, 0), -8 * 60);
        assert!(
            west.covers(datetime!(2026-11-21 00:30 UTC)),
            "16:30 on Friday there"
        );
        assert!(
            !west.covers(datetime!(2026-11-20 16:30 UTC)),
            "08:30 on Friday there"
        );

        // Nights, Monday to Thursday: ten in the evening to six in the
        // morning, and the morning belongs to the evening before.
        let nights = hours(&[1, 2, 3, 4], (22, 0), (6, 0), 0);
        assert_eq!(nights.validate(), Ok(()));
        assert!(
            nights.covers(datetime!(2026-11-16 22:00 UTC)),
            "Monday night"
        );
        assert!(
            nights.covers(datetime!(2026-11-17 05:59 UTC)),
            "…into Tuesday morning"
        );
        assert!(!nights.covers(datetime!(2026-11-17 06:00 UTC)));
        assert!(
            nights.covers(datetime!(2026-11-20 03:00 UTC)),
            "Thursday night into Friday"
        );
        assert!(
            !nights.covers(datetime!(2026-11-20 23:00 UTC)),
            "Friday night is not one of them"
        );
        assert!(
            !nights.covers(datetime!(2026-11-16 03:00 UTC)),
            "nor the small hours of Monday"
        );

        for wrong in [
            hours(&[], (9, 0), (17, 0), 0),
            hours(&[0], (9, 0), (17, 0), 0),
            hours(&[8], (9, 0), (17, 0), 0),
            hours(&[1, 1], (9, 0), (17, 0), 0),
            hours(&[1], (9, 0), (9, 0), 0),
            hours(&[1], (24, 0), (9, 0), 0),
            hours(&[1], (9, 0), (17, 0), 15 * 60),
        ] {
            assert!(wrong.validate().is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn what_is_set_above_holds_below_and_only_ever_narrows() {
        let now = datetime!(2026-11-20 03:00 UTC); // a Friday
        let sale = Window::Freeze {
            from: datetime!(2026-11-19 00:00 UTC),
            to: datetime!(2026-11-28 00:00 UTC),
        };
        let longer = Window::Freeze {
            from: datetime!(2026-11-20 00:00 UTC),
            to: datetime!(2026-12-02 00:00 UTC),
        };
        let weekdays = hours(&[1, 2, 3, 4, 5], (0, 0), (23, 59), 0);
        let weekends = hours(&[6, 7], (0, 0), (23, 59), 0);
        let early = hours(&[5], (1, 0), (2, 0), 0);

        // Nothing set anywhere: it may.
        assert_eq!(held::<&str>(&[], now), None);
        assert_eq!(held(&[("service", vec![]), ("project", vec![])], now), None);
        // A period on the project holds for the service; and is said
        // rather than the hours, with the later of two ends at one place.
        assert_eq!(
            held(
                &[
                    ("service", vec![weekends.clone()]),
                    ("project", vec![sale.clone(), longer.clone()])
                ],
                now
            ),
            Some(Held::Frozen {
                at: "project",
                until: datetime!(2026-12-02 00:00 UTC)
            })
        );
        // Over, or not begun: it does not hold.
        assert_eq!(
            held(
                &[("project", vec![sale.clone()])],
                datetime!(2026-11-28 00:00 UTC)
            ),
            None
        );
        assert_eq!(
            held(&[("project", vec![sale])], datetime!(2026-11-18 23:59 UTC)),
            None
        );
        // Hours: within one of a place's is within that place's.
        assert_eq!(
            held(
                &[("service", vec![weekends.clone(), weekdays.clone()])],
                now
            ),
            None
        );
        assert_eq!(
            held(&[("service", vec![weekends.clone()])], now),
            Some(Held::OutsideHours { at: "service" })
        );
        // And within the hours of every place that has any: what the
        // service allows does not widen what the project allows.
        assert_eq!(
            held(
                &[
                    ("service", vec![weekdays.clone()]),
                    ("project", vec![early.clone()])
                ],
                now
            ),
            Some(Held::OutsideHours { at: "project" })
        );
        assert_eq!(
            held(
                &[("service", vec![early]), ("project", vec![weekdays])],
                now
            ),
            Some(Held::OutsideHours { at: "service" })
        );
    }
}
