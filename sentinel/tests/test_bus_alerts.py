"""T-AM-8 (D-AM-20): the notifier takes the escalation run budget (8a); bus alerts selection and delivery (8b)."""

import os
import unittest
from unittest import mock

# helpers puts sentinel/ on sys.path: it must be imported before the modules below
from helpers import tmpdir
import notify  # noqa: E402


class NotifyBudget(unittest.TestCase):
    def setUp(self):
        d = tmpdir(self)
        p = mock.patch.dict(os.environ, {"SENTINEL_ATLAS": str(d), "SENTINEL_NOTIFY_CMD": "", "SENTINEL_EMAIL": ""})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("SENTINEL_STATE_DIR", None)

    def test_send_or_queue_passes_its_timeout_to_the_one_attempt(self):
        with mock.patch.object(notify, "send", return_value=True) as send:
            self.assertEqual(notify.send_or_queue("s", "b", "bus-alert", timeout=7), "sent")
            notify.send_or_queue("s", "b", "bus-alert")
        self.assertEqual(send.call_args_list[0].kwargs, {"timeout": 7})
        self.assertEqual(send.call_args_list[1].kwargs, {"timeout": notify.NOTIFY_TIMEOUT})

    def test_drain_takes_a_bounded_integer_of_seconds(self):
        ok = ({"sent": 0, "failed": 0, "dropped": 0}, "")
        for argv, seconds in (
            (["drain"], 60.0),
            (["drain", "1"], 1.0),
            (["drain", "45"], 45.0),
            (["drain", "60"], 60.0),
        ):
            with mock.patch.object(notify, "_drain", return_value=ok) as drain:
                self.assertEqual(notify.main(argv), 0)
            drain.assert_called_once_with(seconds)

    def test_drain_rejects_everything_else_with_usage(self):
        for argv in (
            ["drain", "0"],
            ["drain", "61"],
            ["drain", "-3"],
            ["drain", "1.5"],
            ["drain", "x"],
            ["drain", "1", "2"],
            ["bogus"],
            ["drain", "٣"],
        ):
            with mock.patch.object(notify, "_drain") as drain:
                self.assertEqual(notify.main(argv), 2, argv)
            drain.assert_not_called()


if __name__ == "__main__":
    unittest.main()
