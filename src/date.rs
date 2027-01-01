//! Date e ore, tutte in un punto solo (libreria `jiff`, al posto di `chrono` che non è più
//! mantenuta). Le date senza ora sono `Date`; «oggi» è sempre nel fuso orario del computer,
//! salvo le funzioni che dicono UTC.

use jiff::{Span, Timestamp, ZonedDateTime, civil, tz::TimeZone};

pub type Date = civil::Date;

/// Oggi, nel fuso orario del computer.
pub fn today() -> Date {
    ZonedDateTime::now().date()
}

/// Oggi in UTC.
pub fn today_utc() -> Date {
    Timestamp::now().to_zoned_datetime(TimeZone::UTC).date()
}

/// Data e ora attuali nel formato indicato (strftime), nel fuso orario del computer.
pub fn now(fmt: &str) -> String {
    ZonedDateTime::now().strftime(fmt).to_string()
}

/// Secondi dal 1° gennaio 1970 (UTC).
pub fn unix_now() -> i64 {
    Timestamp::now().as_second()
}

/// Data nel formato «AAAA-MM-GG».
pub fn ymd(s: &str) -> Option<Date> {
    parse(s, "%Y-%m-%d")
}

/// Data nel formato indicato (strftime).
pub fn parse(s: &str, fmt: &str) -> Option<Date> {
    Date::strptime(fmt, s.trim()).ok()
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn from_ymd(y: i32, m: u32, d: u32) -> Option<Date> {
    Date::new(y.try_into().ok()?, m.try_into().ok()?, d.try_into().ok()?).ok()
}

/// Giorni da `from` a `to` (negativi se `to` viene prima).
pub fn days(from: Date, to: Date) -> i64 {
    to.since(from).map(|s| i64::from(s.get_days())).unwrap_or(0)
}

/// `d` come «GG/MM/AAAA».
pub fn dmy(d: Date) -> String {
    d.strftime("%d/%m/%Y").to_string()
}

/// Giorno (UTC) di un istante in secondi dal 1970.
pub fn from_unix(ts: i64) -> Option<Date> {
    Some(Timestamp::from_second(ts).ok()?.to_zoned_datetime(TimeZone::UTC).date())
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Un istante in secondi dal 1970, nel fuso del computer e nel formato indicato.
pub fn unix_local(ts: i64, fmt: &str) -> Option<String> {
    Some(Timestamp::from_second(ts).ok()?.to_zoned_datetime(TimeZone::system()).strftime(fmt).to_string())
}

/// Giorno (nel fuso del computer) di un'ora di modifica di un file.
#[allow(dead_code)]
pub fn from_system_time(t: std::time::SystemTime) -> Option<Date> {
    Some(Timestamp::try_from(t).ok()?.to_zoned_datetime(TimeZone::system()).date())
}

/// Giorno di una data nel formato delle email e dei feed («Tue, 08 Dec 2026 10:00:00 +0000»).
pub fn rfc2822(s: &str) -> Option<Date> {
    jiff::fmt::rfc2822::parse(s.trim()).ok().map(|z| z.date())
}

/// Data e ora senza fuso nel formato indicato.
pub fn parse_datetime(s: &str, fmt: &str) -> Option<civil::DateTime> {
    civil::DateTime::strptime(fmt, s.trim()).ok()
}

/// Data e ora UTC di `n` giorni fa.
pub fn utc_days_ago(n: i64) -> civil::DateTime {
    let now = Timestamp::now().to_zoned_datetime(TimeZone::UTC).datetime();
    now.checked_sub(Span::new().days(n)).unwrap_or(now)
}

/// Riscrive una data e ora da un formato a un altro; `None` se non si legge.
pub fn reformat(s: &str, from: &str, to: &str) -> Option<String> {
    Some(parse_datetime(s, from)?.strftime(to).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date() {
        let d = ymd("2026-12-08").unwrap();
        assert_eq!(d.to_string(), "2026-12-08");
        assert_eq!(dmy(d), "08/12/2026");
        assert_eq!(from_ymd(2026, 12, 8), Some(d));
        assert_eq!(from_ymd(2026, 2, 30), None);
        assert_eq!(days(ymd("2026-11-30").unwrap(), d), 8);
        assert_eq!(days(d, ymd("2026-11-30").unwrap()), -8);
        assert_eq!(days(ymd("2025-12-08").unwrap(), d), 365);
        assert_eq!(ymd("2026-13-01"), None);
        assert_eq!(parse("8 Dec 2026", "%d %b %Y"), Some(d));
        assert_eq!(from_unix(1_221_154_281), from_ymd(2008, 9, 11));
        assert_eq!(rfc2822("Tue, 08 Dec 2026 10:00:00 +0000"), Some(d));
        assert_eq!(reformat("2026-12-08 21:05", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M").as_deref(), Some("08/12/2026 21:05"));
        assert!(parse_datetime("2026-12-08T10:11:12", "%Y-%m-%dT%H:%M:%S").is_some());
        assert!(utc_days_ago(3) < utc_days_ago(0));
    }
}
