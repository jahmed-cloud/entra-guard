import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import tasks  # noqa: E402


def test_schedule_uses_the_cron_expression():
    s = tasks.scan_schedule("30 */6 * * 1-5")
    assert s.minute == {30} and s.hour == {0, 6, 12, 18} and s.day_of_week == {1, 2, 3, 4, 5}


def test_default_and_invalid_schedules_scan_daily_at_six():
    for value in (None, "", "every day", "99 6 * * *", "0 6 * *"):
        s = tasks.scan_schedule(value)
        assert (s.minute, s.hour, len(s.day_of_week)) == ({0}, {6}, 7), value


def test_concurrency_is_bounded():
    got = [tasks.worker_concurrency(v) for v in (None, "", "x", "0", "4", "500")]
    assert got == [2, 2, 2, 1, 4, 16]
