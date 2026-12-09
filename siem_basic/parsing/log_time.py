"""
log_time.py - everything about TIME is handled here

Logs write time in many ways. Some have a time zone (+0100), some do not.
Some have a year, some do not (syslog). This file turns all of it into ONE thing:
the time in UTC, like 2026-01-01 06:16:01.

Why UTC? UTC has no summer time or winter time, so logs from different
computers can be compared.

convert_time() returns a dictionary:
  timestamp    the time in UTC
  timezone     the zone the log was written in (+01:00 or Europe/Copenhagen)
  time_source  how much of the time was in the log and how much we had to assume:
                 line                   year and zone were both in the log line
                 assumed_zone           the zone was not in the line, we used LOG_ZONE
                 assumed_year           the year was not in the line, we guessed it
                 assumed_year_and_zone  both were missing (syslog)
"""

# datetime = a date and a time, timedelta = a length of time (for example 1 day),
# timezone = a fixed zone (we use timezone.utc)
from datetime import datetime, timedelta, timezone
# ZoneInfo = a time zone by its NAME (for example Europe/Copenhagen). It knows summer and winter time.
from zoneinfo import ZoneInfo

# The time zone we assume when the log line has none.
# A NAME like Europe/Copenhagen knows when the clocks change, so it is +01:00 in
# winter and +02:00 in summer. A fixed "+1" would be wrong half of the year.
# Set to None to use the time zone of the computer that runs the parser instead.
LOG_ZONE = "Europe/Copenhagen"

# The year we assume when the log line has none (syslog).
# None = use the current year (or last year, if that would put the log in the future).
# Set it to a number, for example 2026, if you read old logs.
ASSUMED_YEAR = None

# How the finished time is written: year-month-day hour:minute:second
OUTPUT_FORMAT = "%Y-%m-%d %H:%M:%S"


# "+0100" becomes "+01:00"
def offset_text(when):
    # %z writes the offset from UTC, for example "+0100"
    offset = when.strftime("%z")
    # offset[:3] = the first 3 characters ("+01"), offset[3:] = the rest ("00"). A ":" between them.
    return offset[:3] + ":" + offset[3:]


# Finds the year for a log time that has none
def pick_year(text, pattern):
    # If ASSUMED_YEAR is set (not None and not 0), use that year
    if ASSUMED_YEAR:
        return ASSUMED_YEAR
    # The date and time right now on this computer
    now = datetime.now()
    # Read the log time as if it was in the current year. We put the year in front of the text,
    # and "%Y " in front of the pattern.
    this_year = datetime.strptime(f"{now.year} {text}", "%Y " + pattern)
    # A log from December that is read in January would end up in the future
    # (+ 1 day = a small margin, so a log from "now" is not moved to last year)
    if this_year > now + timedelta(days=1):
        return now.year - 1
    return now.year


# text    = the time as written in the log, for example "01/Jan/2026:07:16:01 +0100"
# pattern = how it is written (comes from formats.py), for example "%d/%b/%Y:%H:%M:%S %z"
# Raises ValueError if the text does not fit the pattern - the line is then rejected.
def convert_time(text, pattern):
    # A list of the things we had to assume ("year" and/or "zone"). It is empty if the log had everything.
    assumed = []

    # 1. Year: if the pattern has no %Y, the year is not in the log
    if "%Y" not in pattern:
        year = pick_year(text, pattern)
        # Put the year in front of the text and in front of the pattern, so strptime below can read it
        text = f"{year} {text}"
        pattern = "%Y " + pattern
        assumed.append("year")

    # strptime() reads text into a datetime object using the pattern
    # If the text does not fit the pattern, it raises ValueError (and the line is rejected)
    when = datetime.strptime(text, pattern)

    # 2. Zone: if the time has no zone, we have to assume one
    # tzinfo is None = the time has no zone
    if when.tzinfo is None:
        if LOG_ZONE:
            # replace(tzinfo=...) puts the zone on the time. The hour and minute are not changed.
            when = when.replace(tzinfo=ZoneInfo(LOG_ZONE))    # winter/summer time is handled here
            zone = LOG_ZONE
        else:
            # astimezone() with nothing in the ( ) uses the time zone of this computer
            when = when.astimezone()                          # this computer's own time zone
            zone = offset_text(when)
        assumed.append("zone")
    else:
        zone = offset_text(when)                              # the log told us

    # LIMITATION: when the clocks go back in October, the hour 02:00-03:00 happens twice.
    # A log without a zone cannot say which one it was.

    # time_source says what we had to assume.
    # "_and_".join(["year", "zone"]) gives "year_and_zone", so we get for example "assumed_year_and_zone"
    if assumed:
        time_source = "assumed_" + "_and_".join(assumed)
    else:
        time_source = "line"

    return {
        # Convert the time to UTC and write it as text (for example 2026-01-01 06:16:01)
        "timestamp": when.astimezone(timezone.utc).strftime(OUTPUT_FORMAT),
        "timezone": zone,
        "time_source": time_source,
    }