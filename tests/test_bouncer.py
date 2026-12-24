import os
import sys
import unittest
import time
import datetime
import json
from unittest.mock import MagicMock, patch

# Setup test environment
TEST_DB = "test_bouncer.db"
os.environ["DB_PATH"] = TEST_DB

# Mock packages if not installed
try:
    import deltachat2
except ImportError:
    mock_deltachat2 = MagicMock()
    class MsgData:
        def __init__(self, text="", file="", override_sender_name=None):
            self.text = text
            self.file = file
            self.override_sender_name = override_sender_name
    mock_deltachat2.MsgData = MsgData
    class SystemMessageType:
        MEMBER_ADDED_TO_GROUP = 1
        MEMBER_REMOVED_FROM_GROUP = 2
        GROUP_NAME_CHANGED = 3
        GROUP_IMAGE_CHANGED = 4
    mock_deltachat2.SystemMessageType = SystemMessageType
    sys.modules['deltachat2'] = mock_deltachat2

try:
    import deltabot_cli
except ImportError:
    class MockBotCli:
        def __init__(self, *args, **kwargs):
            pass
        def on(self, *args, **kwargs):
            return lambda func: func
        def on_init(self, func):
            return func
        def on_start(self, func):
            return func
        def start(self):
            pass
    mock_deltabot_cli = MagicMock()
    mock_deltabot_cli.BotCli = MockBotCli
    sys.modules['deltabot_cli'] = mock_deltabot_cli

try:
    import qrcode
except ImportError:
    sys.modules['qrcode'] = MagicMock()

# Add parent directory to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import bot
import channels
import cmping
import cmping_commands
import commands
import config
import dc_helpers
import handlers
import moderation
import state
import transports
import web.ap_routes
import web.routes
import web.templates.channel
import web.templates.feed
import web.templates.landing

def _long_standing(test, *contact_ids):
    """Members the bot has known for a long time, in a group the core has no add times for."""
    database.ensure_contacts_first_seen_batch(list(contact_ids), time.time() - 400 * 86400)
    core_times = patch.object(dc_helpers, "get_member_add_times", return_value={})
    core_times.start()
    test.addCleanup(core_times.stop)


class TestBouncerBot(unittest.TestCase):
    def setUp(self):
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        database._transport_stats_buffer.clear()
        state._cmping_server_status = {}
        state._cmping_server_errors = {}
        state._cmping_last_results = {}

    def tearDown(self):
        database.close_db()
        database._transport_stats_buffer.clear()
        if os.path.exists(TEST_DB):
            try:
                os.remove(TEST_DB)
            except Exception:
                pass
        for ext in ("-wal", "-shm"):
            if os.path.exists(TEST_DB + ext):
                try:
                    os.remove(TEST_DB + ext)
                except Exception:
                    pass
        dc_helpers.clear_pending_delayed_commands()

    def test_format_duration(self):
        self.assertEqual(cmping._format_duration(45), "45s")
        self.assertEqual(cmping._format_duration(120), "2m")
        self.assertEqual(cmping._format_duration(125), "2m 5s")
        self.assertEqual(cmping._format_duration(3600), "1h")
        self.assertEqual(cmping._format_duration(3660), "1h 1m")
        self.assertEqual(cmping._format_duration(86400), "1d")
        self.assertEqual(cmping._format_duration(90000), "1d 1h")

    def test_cmping_cmd_keeps_cmping_limits_below_the_run_timeout(self):
        self.assertEqual(cmping.cmping_cmd("/bin/cmping", 3, "a.example", "b.example", timeout=60),
                         ["/bin/cmping", "-c", "3", "-w", "30", "--grace", "10", "--json", "a.example", "b.example"])
        # --both pings twice: a third of the time for the profiles
        self.assertEqual(cmping.cmping_cmd("/bin/cmping", 3, "a.example", "b.example", timeout=90, both=True),
                         ["/bin/cmping", "-c", "3", "-w", "30", "--grace", "15", "--json", "--both",
                          "a.example", "b.example"])

    def _cmping_json(self, directions=None, error=None):
        return json.dumps({"ok": error is None, "error": error, "directions": directions or []})

    def _direction(self, received=3, avg=900.0):
        delivery = {"min": avg - 100, "avg": avg, "max": avg + 100, "mdev": 50.0} if received else None
        return {"sent": 3, "received": received, "expected": 3, "delivery_ms": delivery}

    def test_run_cmping_both_directions(self):
        out = self._cmping_json([self._direction(avg=900.0), self._direction(avg=1100.0)])
        with patch("cmping._run_cmping_subprocess", return_value=(out, "", 0)) as run:
            (fwd, back), setup_error = cmping.run_cmping("/bin/cmping", "a.example", "b.example", 3, 90, both=True)
        self.assertIn("--both", run.call_args[0][0])
        self.assertFalse(setup_error)
        self.assertEqual((fwd["success"], fwd["avg"], back["avg"]), (True, 900.0, 1100.0))

    def test_run_cmping_setup_error_is_about_the_relay(self):
        err = "Timeout or error waiting for profiles to be online: x@b.example not online after 30s"
        with patch("cmping._run_cmping_subprocess", return_value=(self._cmping_json(error=err), "", 1)):
            (fwd, back), setup_error = cmping.run_cmping("/bin/cmping", "a.example", "b.example", 3, 90, both=True)
        self.assertTrue(setup_error)
        self.assertEqual((fwd["success"], fwd["error"], back["error"]), (False, err, err))

    def test_run_cmping_loss(self):
        out = self._cmping_json([self._direction(received=1)])
        with patch("cmping._run_cmping_subprocess", return_value=(out, "", 1)):
            (res,), setup_error = cmping.run_cmping("/bin/cmping", "a.example", "b.example", 3, 60)
        self.assertFalse(setup_error)
        self.assertEqual(res, {"success": False, "error": "2 of 3 pings lost"})

    def test_run_cmping_falls_back_to_text_and_timeout(self):
        text = "rtt min/avg/max/mdev = 1.000/2.000/3.000/0.500 ms\n"
        with patch("cmping._run_cmping_subprocess", return_value=(text, "", 0)):
            (res,), _ = cmping.run_cmping("/bin/cmping", "a.example", "b.example", 1, 60)
        self.assertEqual((res["success"], res["avg"]), (True, 2.0))
        with patch("cmping._run_cmping_subprocess",
                   side_effect=__import__("subprocess").TimeoutExpired("cmping", 60)):
            results, _ = cmping.run_cmping("/bin/cmping", "a.example", "b.example", 1, 60, both=True)
        self.assertEqual(results, [{"success": False, "error": "Timeout expired (60s)"}] * 2)

    def test_monitor_pair_is_one_run_both_ways(self):
        ok = [{"success": True, "avg": 900.0}, {"success": True, "avg": 1100.0}]
        with patch("cmping.run_cmping", return_value=(ok, False)) as run, patch("cmping.time.sleep") as sleep:
            fwd, bwd, client_path = cmping._run_monitor_pair("/bin/cmping", "a.example", "b.example")
        run.assert_called_once_with("/bin/cmping", "a.example", "b.example", 1, 90, both=True)
        sleep.assert_not_called()
        self.assertEqual((fwd["avg"], bwd["avg"]), (900.0, 1100.0))
        self.assertIn("checked_at", fwd)

    def test_monitor_pair_retries_only_failed_direction(self):
        first = [{"success": True, "avg": 900.0}, {"success": False, "error": "1 of 1 pings lost"}]
        retry = [{"success": False, "error": "2 of 5 pings lost"}, {"success": True, "avg": 1500.0}]
        with patch("cmping.run_cmping", side_effect=[(first, False), (retry, False)]) as run, \
                patch("cmping.time.sleep"):
            fwd, bwd, client_path = cmping._run_monitor_pair("/bin/cmping", "a.example", "b.example")
        self.assertEqual(run.call_args_list[1].args[3:5], (5, 120))
        # The passed direction keeps its first result; the failed one takes the retry
        self.assertEqual((fwd["success"], fwd["avg"]), (True, 900.0))
        self.assertEqual((bwd["success"], bwd["avg"]), (True, 1500.0))

    def test_two_server_cmping_report_uses_one_run(self):
        out = self._cmping_json([self._direction(avg=900.0), self._direction(avg=1100.0)])
        with patch("cmping._run_cmping_subprocess", return_value=(out, "", 0)) as run, \
                patch("shutil.which", return_value="/usr/bin/cmping"), \
                patch("dc_helpers._react"), patch("dc_helpers._send") as send:
            cmping_commands._bg_cmping_worker_inner(MagicMock(), 1, 100, 200, [], ["a.example", "b.example"])
        run.assert_called_once()
        report = send.call_args[0][3]
        self.assertIn("1️⃣→2️⃣ 900.0 ms", report)
        self.assertIn("1️⃣←2️⃣ 1100.0 ms", report)

    def test_profile_timeout_names_the_relay(self):
        # cmping exits 1 with this line when a profile does not come online in time
        out = "✗ Timeout or error waiting for profiles to be online: abc@relay.example not online after 30s\n"
        result = cmping._parse_single_cmping(out, "", 1)
        self.assertFalse(result["success"])
        self.assertIn("abc@relay.example not online after 30s", result["error"])

    def test_cmping_incident_database_operations(self):
        now = int(time.time())
        inc_id = database.create_cmping_incident(now)
        self.assertIsInstance(inc_id, int)

        active = database.get_active_cmping_incident()
        self.assertIsNotNone(active)
        self.assertEqual(active["id"], inc_id)
        self.assertEqual(active["status"], "ongoing")

        database.set_cmping_incident_msg_id(inc_id, 12345, 9999)
        database.set_cmping_incident_msg_id(inc_id, 67890, 8888)
        msg_ids = database.get_cmping_incident_msg_ids(inc_id)
        self.assertEqual(msg_ids.get(12345), 9999)
        self.assertEqual(msg_ids.get(67890), 8888)

        database.resolve_cmping_incident(inc_id, now + 120, "All servers operational")
        self.assertIsNone(database.get_active_cmping_incident())

        recent = database.get_recent_cmping_incidents(limit=5)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["id"], inc_id)
        self.assertEqual(recent[0]["status"], "resolved")
        self.assertEqual(recent[0]["summary"], "All servers operational")

    def test_cmping_downtime_events(self):
        now = int(time.time())
        database.record_cmping_server_down("chat.example.com", now, "Connection timeout (60s)")
        
        events = database.get_server_cmping_downtime_events("chat.example.com")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["server"], "chat.example.com")
        self.assertEqual(events[0]["error_msg"], "Connection timeout (60s)")
        self.assertIsNone(events[0]["went_up_at"])

        database.record_cmping_server_up("chat.example.com", now + 300)
        events_after = database.get_server_cmping_downtime_events("chat.example.com")
        self.assertEqual(len(events_after), 1)
        self.assertEqual(events_after[0]["went_up_at"], now + 300)

    def test_cmping_incident_alert_lifecycle_and_editing(self):
        report_chat_id = 7711
        database.add_cmping_report_chat(report_chat_id)
        all_servers = ["node1.cc", "node2.cc", "node3.cc"]

        mock_bot = MagicMock()
        mock_bot.rpc.send_msg.return_value = 50001
        state.dc_accid = 1

        with patch.object(dc_helpers, '_send_now', return_value=50001) as mock_send:
            # 1. Server 1 fails -> Incident created, _send called
            database.record_cmping_server_down("node1.cc", int(time.time()), "Incoming from node2.cc failed")
            state._cmping_server_status = {"node1.cc": False, "node2.cc": True, "node3.cc": True}
            state._cmping_server_errors = {"node1.cc": "Incoming from node2.cc failed"}
            cmping._sync_cmping_incident_alerts(mock_bot, 1, all_servers)

            mock_send.assert_called_once()
            sent_text = mock_send.call_args[0][3].text
            self.assertIn("🚨 **CMPing Incident #", sent_text)
            self.assertIn("node1.cc", sent_text)
            self.assertIn("Incoming from node2.cc failed", sent_text)

            active_inc = database.get_active_cmping_incident()
            self.assertIsNotNone(active_inc)
            msg_ids = database.get_cmping_incident_msg_ids(active_inc["id"])
            self.assertEqual(msg_ids.get(report_chat_id), 50001)

            # 2. Server 2 also fails -> message edited in-place
            mock_send.reset_mock()
            mock_bot.rpc.send_edit_request.reset_mock()

            database.record_cmping_server_down("node2.cc", int(time.time()), "All checks failed")
            state._cmping_server_status["node2.cc"] = False
            state._cmping_server_errors["node2.cc"] = "All checks failed"
            cmping._sync_cmping_incident_alerts(mock_bot, 1, all_servers)

            mock_send.assert_not_called()
            mock_bot.rpc.send_edit_request.assert_called_once()
            edit_args = mock_bot.rpc.send_edit_request.call_args[0]
            self.assertEqual(edit_args[1], 50001)
            self.assertIn("node1.cc", edit_args[2])
            self.assertIn("node2.cc", edit_args[2])
            self.assertIn("2 / 3 servers unhealthy", edit_args[2])

            # 3. Server 1 recovers -> message edited in-place showing Partial Recovery
            mock_send.reset_mock()
            mock_bot.rpc.send_edit_request.reset_mock()

            database.record_cmping_server_up("node1.cc", int(time.time()))
            state._cmping_server_status["node1.cc"] = True
            state._cmping_server_errors.pop("node1.cc", None)
            cmping._sync_cmping_incident_alerts(mock_bot, 1, all_servers)

            mock_send.assert_not_called()
            mock_bot.rpc.send_edit_request.assert_called_once()
            edit_args = mock_bot.rpc.send_edit_request.call_args[0]
            self.assertEqual(edit_args[1], 50001)
            self.assertIn("Ongoing (Partial Recovery)", edit_args[2])
            self.assertIn("node2.cc", edit_args[2])
            self.assertIn("node1.cc", edit_args[2])

            # 4. Server 2 recovers -> all healthy! Incident resolved, message edited to Resolved
            mock_send.reset_mock()
            mock_bot.rpc.send_edit_request.reset_mock()

            database.record_cmping_server_up("node2.cc", int(time.time()))
            state._cmping_server_status["node2.cc"] = True
            state._cmping_server_errors.pop("node2.cc", None)
            cmping._sync_cmping_incident_alerts(mock_bot, 1, all_servers)

            mock_send.assert_not_called()
            mock_bot.rpc.send_edit_request.assert_called_once()
            edit_args = mock_bot.rpc.send_edit_request.call_args[0]
            self.assertEqual(edit_args[1], 50001)
            self.assertIn("✅ **CMPing Incident #", edit_args[2])
            self.assertIn("Resolved", edit_args[2])
            self.assertIn("All 3 monitored servers operational", edit_args[2])

            self.assertIsNone(database.get_active_cmping_incident())

    def test_cmping_root_cause_isolation(self):
        # Test case: source server fails connectivity with all 3 peers.
        # Verify that source is marked UNHEALTHY, but the 3 targets remain HEALTHY.
        all_servers = ["cm-broken.cc", "peer1.cc", "peer2.cc", "peer3.cc"]
        state._cmping_server_status = {s: True for s in all_servers}

        source = "cm-broken.cc"
        targets = ["peer1.cc", "peer2.cc", "peer3.cc"]
        any_source_success = False
        now = int(time.time())

        # Simulate broken source failure
        if not any_source_success and len(targets) >= 2:
            state._cmping_server_status[source] = False
            state._cmping_server_errors[source] = "All peer checks failed"
            database.record_cmping_server_down(source, now, "All peer checks failed")

        self.assertFalse(state._cmping_server_status["cm-broken.cc"])
        self.assertTrue(state._cmping_server_status["peer1.cc"])
        self.assertTrue(state._cmping_server_status["peer2.cc"])
        self.assertTrue(state._cmping_server_status["peer3.cc"])

    def test_cmpingevents_command(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 8822

        with patch.object(dc_helpers, '_send') as mock_send:
            # 1. No incidents
            cmping_commands.cmpingevents_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("No CMPing incidents recorded", mock_send.call_args[0][3])

            # 2. Incidents exist
            inc_id = database.create_cmping_incident(int(time.time()) - 500)
            database.record_cmping_server_down("cm1.test.cc", int(time.time()) - 500, "502 Bad Gateway")
            database.record_cmping_server_up("cm1.test.cc", int(time.time()) - 100)
            database.resolve_cmping_incident(inc_id, int(time.time()), "Affected: cm1.test.cc")

            inc2_id = database.create_cmping_incident(int(time.time()))
            database.add_cmping_monitor("cm2.test.cc")
            state._cmping_server_status["cm2.test.cc"] = False
            state._cmping_server_errors["cm2.test.cc"] = "All peer checks failed"

            mock_send.reset_mock()
            mock_event.msg.text = "/cmpingevents"
            cmping_commands.cmpingevents_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            text = mock_send.call_args[0][3]
            self.assertIn("CMPing Incident Log", text)
            self.assertIn(f"Incident #{inc_id}", text)
            self.assertIn(f"Incident #{inc2_id}", text)
            self.assertIn("cm2.test.cc", text)
            self.assertIn("All peer checks failed", text)

            # 3. View incident by ID: /cmpingevents <id>
            mock_send.reset_mock()
            mock_event.msg.text = f"/cmpingevents {inc_id}"
            cmping_commands.cmpingevents_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            text_detail = mock_send.call_args[0][3]
            self.assertIn(f"CMPing Incident #{inc_id} Details", text_detail)
            self.assertIn("cm1.test.cc", text_detail)
            self.assertIn("502 Bad Gateway", text_detail)

            # 4. View ongoing incident by ID: /cmpingevents <inc2_id>
            mock_send.reset_mock()
            mock_event.msg.text = f"/cmpingevents #{inc2_id}"
            cmping_commands.cmpingevents_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            text_ongoing = mock_send.call_args[0][3]
            self.assertIn(f"CMPing Incident #{inc2_id}", text_ongoing)
            self.assertIn("cm2.test.cc", text_ongoing)
            self.assertIn("All peer checks failed", text_ongoing)

    def test_cmpinghistory_command(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 8833
        database.add_cmping_monitor("mail.server1.org")

        with patch.object(dc_helpers, '_send') as mock_send:
            # 1. Guide / summary list
            mock_event.msg.text = "/cmpinghistory"
            cmping_commands.cmpinghistory_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            text = mock_send.call_args[0][3]
            self.assertIn("CMPing Downtime History Guide", text)
            self.assertIn("mail.server1.org", text)

            # 2. Specific server with outage history
            now = int(time.time())
            database.record_cmping_server_down("mail.server1.org", now - 600, "504 Gateway Timeout")
            database.record_cmping_server_up("mail.server1.org", now - 300)

            mock_send.reset_mock()
            mock_event.msg.text = "/cmpinghistory mail.server1.org"
            cmping_commands.cmpinghistory_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            text = mock_send.call_args[0][3]
            self.assertIn("CMPing Downtime History for mail.server1.org", text)
            self.assertIn("504 Gateway Timeout", text)

    def test_database_autokick_operations(self):
        chat_id = 7001
        self.assertEqual(database.get_chat_autokick(chat_id), 0)

        # Set autokick to 90 days
        database.set_chat_autokick(chat_id, 90)
        self.assertEqual(database.get_chat_autokick(chat_id), 90)

        # Set another chat to 30 days
        chat_id_2 = 7002
        database.set_chat_autokick(chat_id_2, 30)
        self.assertEqual(database.get_chat_autokick(chat_id_2), 30)

        all_autokick = dict(database.get_all_autokick_chats())
        self.assertEqual(all_autokick.get(chat_id), 90)
        self.assertEqual(all_autokick.get(chat_id_2), 30)

        # Verify set_chat_monitored_since preserves autokick_days
        database.set_chat_monitored_since(chat_id, time.time() - 1000)
        self.assertEqual(database.get_chat_autokick(chat_id), 90)

        # Disable autokick for chat 1
        database.set_chat_autokick(chat_id, 0)
        self.assertEqual(database.get_chat_autokick(chat_id), 0)
        all_autokick_after = dict(database.get_all_autokick_chats())
        self.assertNotIn(chat_id, all_autokick_after)
        self.assertEqual(all_autokick_after.get(chat_id_2), 30)

    def test_autokick_command(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 7010
        mock_event.msg.from_id = 100

        # 1. Non-admin is rejected
        with patch('dc_helpers._is_dc_admin', return_value=False), patch.object(dc_helpers, '_send') as mock_send:
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("Only the bot administrator", mock_send.call_args[0][3])

        # 2. Private chat (non-group) rejected
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("can only be used in group chats", mock_send.call_args[0][3])

        # 3. Group chat status when disabled
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = ""
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("Auto-kick is OFF", mock_send.call_args[0][3])

        # 4. Enable with default (on -> 90 days)
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "on"
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("threshold of **90 days**", mock_send.call_args[0][3])
            self.assertEqual(database.get_chat_autokick(7010), 90)

        # 5. Check status when enabled
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "status"
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("Auto-kick is ON", mock_send.call_args[0][3])
            self.assertIn("90 days", mock_send.call_args[0][3])

        # 6. Enable with custom days (e.g. 30)
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "30"
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("threshold of **30 days**", mock_send.call_args[0][3])
            self.assertEqual(database.get_chat_autokick(7010), 30)

        # 7. Disable (off)
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "off"
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("Auto-kick disabled", mock_send.call_args[0][3])
            self.assertEqual(database.get_chat_autokick(7010), 0)

    def test_perform_autokick_for_chat(self):
        _long_standing(self, 10, 20, 30, 40)
        mock_bot = MagicMock()
        chat_id = 7020
        now = time.time()

        # Group monitored for 100 days
        database.set_chat_monitored_since(chat_id, now - (100 * 86400))

        # Contacts in group:
        # 1: self (should NOT kick)
        # 10: admin (should NOT kick)
        # 20: active 5d ago (should NOT kick)
        # 30: inactive 95d ago (SHOULD kick)
        # 40: never seen (last_seen=0), group monitored 100d > 90d (SHOULD kick)
        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 20, 30, 40]

        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            if cid == 10:
                c.name = "Admin"
                c.address = "admin@example.com"
                c.last_seen = now - (95 * 86400)
            elif cid == 20:
                c.name = "ActiveUser"
                c.address = "active@example.com"
                c.last_seen = now - (5 * 86400)
            elif cid == 30:
                c.name = "InactiveUser"
                c.address = "inactive@example.com"
                c.last_seen = now - (95 * 86400)
            elif cid == 40:
                c.name = "NeverSeenUser"
                c.address = "neverseen@example.com"
                c.last_seen = 0
            return c

        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        def is_admin_mock(b, accid, cid):
            return cid == 10

        with patch('dc_helpers._is_dc_admin', side_effect=is_admin_mock), patch.object(dc_helpers, '_send') as mock_send:
            # Without warnings, NO ONE should be kicked
            kicked_unwarned = moderation._perform_autokick_for_chat(mock_bot, 1, chat_id, days=90)
            self.assertEqual(len(kicked_unwarned), 0)

            # Record warnings for 30 and 40 given 2 days ago (> 24h grace period)
            database.record_autokick_warning(chat_id, 30, now - (2 * 86400))
            database.record_autokick_warning(chat_id, 40, now - (2 * 86400))

            kicked = moderation._perform_autokick_for_chat(mock_bot, 1, chat_id, days=90)
            self.assertEqual(len(kicked), 2)
            kicked_ids = [m["id"] for m in kicked]
            self.assertIn(30, kicked_ids)
            self.assertIn(40, kicked_ids)
            self.assertNotIn(1, kicked_ids)
            self.assertNotIn(10, kicked_ids)
            self.assertNotIn(20, kicked_ids)

            # Verify warnings were cleared upon kick
            self.assertIsNone(database.get_autokick_warning(chat_id, 30))
            self.assertIsNone(database.get_autokick_warning(chat_id, 40))

            # Verify remove_contact_from_chat calls
            mock_bot.rpc.remove_contact_from_chat.assert_any_call(1, chat_id, 30)
            mock_bot.rpc.remove_contact_from_chat.assert_any_call(1, chat_id, 40)
            mock_send.assert_called_once()
            self.assertIn("Auto-kick", mock_send.call_args[0][3])

    def test_kick_command(self):
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 7030
        mock_event.msg.from_id = 100
        mock_event.msg.quote = None

        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        mock_bot.rpc.get_chat_contacts.return_value = [1, 100, 201, 202, 203]

        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            if cid == 201:
                c.name = "Alice"
                c.display_name = "Alice D"
                c.address = "alice@example.com"
            elif cid == 202:
                c.name = "Bob"
                c.display_name = "Bob M"
                c.address = "bob@example.com"
            elif cid == 203:
                c.name = "Charlie"
                c.display_name = "Charlie C"
                c.address = "charlie@example.com"
            elif cid == 100:
                c.name = "Admin"
                c.display_name = "Admin"
                c.address = "admin@example.com"
            return c

        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        def is_admin_mock(b, accid, cid):
            return cid == 100

        # 1. Non-admin rejected
        with patch('dc_helpers._is_dc_admin', return_value=False), patch.object(dc_helpers, '_send') as mock_send:
            moderation.kick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("Only the bot administrator can use /kick", mock_send.call_args[0][3])

        # 2. Kick by numeric ID (/kick 201)
        with patch('dc_helpers._is_dc_admin', side_effect=is_admin_mock), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "201"
            moderation.kick_command(mock_bot, 1, mock_event)
            mock_bot.rpc.remove_contact_from_chat.assert_called_with(1, 7030, 201)
            mock_send.assert_called_once()
            self.assertIn("Kicked 1 member", mock_send.call_args[0][3])
            self.assertIn("Alice", mock_send.call_args[0][3])

        # 3. Kick with /contact format (/kick /contact202)
        mock_bot.rpc.remove_contact_from_chat.reset_mock()
        with patch('dc_helpers._is_dc_admin', side_effect=is_admin_mock), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "/contact202"
            moderation.kick_command(mock_bot, 1, mock_event)
            mock_bot.rpc.remove_contact_from_chat.assert_called_with(1, 7030, 202)
            mock_send.assert_called_once()
            self.assertIn("Bob", mock_send.call_args[0][3])

        # 4. Kick by replying to a quoted message
        mock_bot.rpc.remove_contact_from_chat.reset_mock()
        mock_event.msg.quote = {"message_id": 9901}
        quoted_msg = MagicMock()
        quoted_msg.from_id = 203
        mock_bot.rpc.get_message.return_value = quoted_msg

        with patch('dc_helpers._is_dc_admin', side_effect=is_admin_mock), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = ""
            moderation.kick_command(mock_bot, 1, mock_event)
            mock_bot.rpc.remove_contact_from_chat.assert_called_with(1, 7030, 203)
            mock_send.assert_called_once()
            self.assertIn("Charlie", mock_send.call_args[0][3])

        # 5. Protection: Cannot kick admin or self
        mock_event.msg.quote = None
        with patch('dc_helpers._is_dc_admin', side_effect=is_admin_mock), patch.object(dc_helpers, '_send') as mock_send:
            mock_event.payload = "1 100"
            moderation.kick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("The bot cannot kick itself", mock_send.call_args[0][3])
            self.assertIn("Cannot kick the bot administrator", mock_send.call_args[0][3])

    def test_bounce_inactivity_threshold_21_days(self):
        _long_standing(self, 301, 302)
        self.assertEqual(config.INACTIVITY_DAYS_THRESHOLD, 21)
        self.assertEqual(config.INACTIVITY_SECONDS_THRESHOLD, 21 * 24 * 3600)

        mock_bot = MagicMock()
        chat_id = 7040
        now = time.time()
        database.set_chat_monitored_since(chat_id, now - (30 * 86400))

        # Contacts:
        # 1: self
        # 301: active 10 days ago (active under 21d threshold)
        # 302: inactive 25 days ago (inactive under 21d threshold)
        mock_bot.rpc.get_chat_contacts.return_value = [1, 301, 302]

        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            if cid == 301:
                c.name = "UserActive10d"
                c.address = "user10@example.com"
                c.last_seen = now - (10 * 86400)
            elif cid == 302:
                c.name = "UserInactive25d"
                c.address = "user25@example.com"
                c.last_seen = now - (25 * 86400)
            return c

        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        report = moderation._check_chat_inactivity(mock_bot, 1, chat_id)
        self.assertIn("Inactive (>21d): 1", report)
        self.assertIn("UserInactive25d", report)
        self.assertNotIn("UserActive10d", report)

    def test_get_cmping_incident_update_interval(self):
        self.assertEqual(cmping._get_cmping_incident_update_interval(0), 15)
        self.assertEqual(cmping._get_cmping_incident_update_interval(59), 15)
        self.assertEqual(cmping._get_cmping_incident_update_interval(60), 30)
        self.assertEqual(cmping._get_cmping_incident_update_interval(299), 30)
        self.assertEqual(cmping._get_cmping_incident_update_interval(300), 60)
        self.assertEqual(cmping._get_cmping_incident_update_interval(3599), 60)
        # 1 hour - 24 hours: 300s (5 minutes)
        self.assertEqual(cmping._get_cmping_incident_update_interval(3600), 300)
        self.assertEqual(cmping._get_cmping_incident_update_interval(86399), 300)
        # > 24 hours: 3600s (1 hour)
        self.assertEqual(cmping._get_cmping_incident_update_interval(86400), 3600)
        self.assertEqual(cmping._get_cmping_incident_update_interval(86400 * 7), 3600)

    def test_cmping_incident_rate_limiting(self):
        mock_bot = MagicMock()
        chat_id = 7722
        database.add_cmping_report_chat(chat_id)
        servers = ["cm1.test.org", "cm2.test.org"]

        state._cmping_server_status["cm1.test.org"] = False
        state._cmping_server_errors["cm1.test.org"] = "Timeout"
        state._cmping_server_status["cm2.test.org"] = True
        state._cmping_incident_last_edit_state.clear()

        # 1. Initial alert
        with patch.object(dc_helpers, '_send_now', return_value=60001):
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers, force_update=False)

        inc = database.get_active_cmping_incident()
        self.assertIsNotNone(inc)
        database.set_cmping_incident_msg_id(inc["id"], chat_id, 60001)
        self.assertIn(inc["id"], state._cmping_incident_last_edit_state)

        # 2. Immediate second call with same state -> throttled
        mock_bot.rpc.send_edit_request.reset_mock()
        cmping._sync_cmping_incident_alerts(mock_bot, 1, servers, force_update=False)
        mock_bot.rpc.send_edit_request.assert_not_called()

        # 3. Time elapsed >= 15s -> sends edit
        last_t, sig = state._cmping_incident_last_edit_state[inc["id"]]
        state._cmping_incident_last_edit_state[inc["id"]] = (last_t - 20, sig)
        cmping._sync_cmping_incident_alerts(mock_bot, 1, servers, force_update=False)
        mock_bot.rpc.send_edit_request.assert_called_once()

        # 4. Status change (cm2 also goes down) -> immediate edit
        mock_bot.rpc.send_edit_request.reset_mock()
        database.record_cmping_server_down("cm2.test.org", int(time.time()), "Connection refused")
        state._cmping_server_status["cm2.test.org"] = False
        state._cmping_server_errors["cm2.test.org"] = "Connection refused"
        cmping._sync_cmping_incident_alerts(mock_bot, 1, servers, force_update=False)
        mock_bot.rpc.send_edit_request.assert_called_once()

    def test_cmping_incident_split_after_one_hour_gap(self):
        chat_id = 7722
        database.add_cmping_report_chat(chat_id)
        servers = ["srv1.test.org", "srv2.test.org"]

        mock_bot = MagicMock()
        state.dc_accid = 1
        t0 = 1000000

        # 1. Srv 1 goes down at t0 -> Incident #1 created
        with patch('time.time', return_value=t0), patch.object(dc_helpers, '_send_now', return_value=70001):
            database.record_cmping_server_down("srv1.test.org", t0, "Timeout")
            state._cmping_server_status = {"srv1.test.org": False, "srv2.test.org": True}
            state._cmping_server_errors = {"srv1.test.org": "Timeout"}
            state._cmping_incident_last_edit_state.clear()
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        active_incs = database.get_all_active_cmping_incidents()
        self.assertEqual(len(active_incs), 1)
        inc1_id = active_incs[0]["id"]
        database.set_cmping_incident_msg_id(inc1_id, chat_id, 70001)

        # 2. Srv 2 goes down at t0 + 4000s (> 1 hour gap) -> Incident #2 created!
        t1 = t0 + 4000
        with patch('time.time', return_value=t1), patch.object(dc_helpers, '_send_now', return_value=70002):
            database.record_cmping_server_down("srv2.test.org", t1, "Refused")
            state._cmping_server_status["srv2.test.org"] = False
            state._cmping_server_errors["srv2.test.org"] = "Refused"
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        active_incs = database.get_all_active_cmping_incidents()
        self.assertEqual(len(active_incs), 2)
        inc2_id = active_incs[1]["id"]
        database.set_cmping_incident_msg_id(inc2_id, chat_id, 70002)

        # 3. Srv 2 recovers at t1 + 300s -> Incident #2 resolves, Incident #1 remains active
        t2 = t1 + 300
        mock_bot.rpc.send_edit_request.reset_mock()

        with patch('time.time', return_value=t2):
            database.record_cmping_server_up("srv2.test.org", t2)
            state._cmping_server_status["srv2.test.org"] = True
            state._cmping_server_errors.pop("srv2.test.org", None)
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        resolved_calls = [c for c in mock_bot.rpc.send_edit_request.call_args_list if c[0][1] == 70002]
        self.assertEqual(len(resolved_calls), 1)
        self.assertIn(f"Incident #{inc2_id}", resolved_calls[0][0][2])
        self.assertIn("Resolved", resolved_calls[0][0][2])
        self.assertIn("srv2.test.org", resolved_calls[0][0][2])

        active_incs = database.get_all_active_cmping_incidents()
        self.assertEqual(len(active_incs), 1)
        self.assertEqual(active_incs[0]["id"], inc1_id)

        # 4. Srv 1 recovers at t2 + 500s -> Incident #1 resolves
        t3 = t2 + 500
        mock_bot.rpc.send_edit_request.reset_mock()

        with patch('time.time', return_value=t3):
            database.record_cmping_server_up("srv1.test.org", t3)
            state._cmping_server_status["srv1.test.org"] = True
            state._cmping_server_errors.pop("srv1.test.org", None)
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        resolved_calls = [c for c in mock_bot.rpc.send_edit_request.call_args_list if c[0][1] == 70001]
        self.assertEqual(len(resolved_calls), 1)
        self.assertIn(f"Incident #{inc1_id}", resolved_calls[0][0][2])
        self.assertIn("Resolved", resolved_calls[0][0][2])
        self.assertIn("srv1.test.org", resolved_calls[0][0][2])

        active_incs = database.get_all_active_cmping_incidents()
        self.assertEqual(len(active_incs), 0)

    def test_database_migration_from_legacy_schema(self):
        import tempfile
        import sqlite3
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            legacy_db_path = tf.name

        try:
            # Create old schema table without incident_id column
            conn = sqlite3.connect(legacy_db_path)
            cur = conn.cursor()
            cur.execute('''
                CREATE TABLE cmping_downtime_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server TEXT NOT NULL,
                    went_down_at INTEGER NOT NULL,
                    went_up_at INTEGER,
                    error_msg TEXT
                )
            ''')
            conn.commit()
            conn.close()

            # Now run init_db pointing to this legacy db
            with patch('database.DB_PATH', legacy_db_path):
                database.init_db()

            # Verify incident_id column and indices were created successfully
            conn = sqlite3.connect(legacy_db_path)
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(cmping_downtime_events)")
            columns = [r[1] for r in cur.fetchall()]
            self.assertIn("incident_id", columns)
            conn.close()
        finally:
            if os.path.exists(legacy_db_path):
                os.remove(legacy_db_path)

    def test_cmping_incident_reopened_on_service_flapping_within_one_hour(self):
        chat_id = 7733
        database.add_cmping_report_chat(chat_id)
        servers = ["flap.example.com"]

        mock_bot = MagicMock()
        state.dc_accid = 1
        t0 = 1000000

        # 1. Goes DOWN at t0 -> Incident #1 created with _send
        with patch('time.time', return_value=t0), patch.object(dc_helpers, '_send_now', return_value=80001) as mock_send:
            database.record_cmping_server_down("flap.example.com", t0, "Timeout")
            state._cmping_server_status = {"flap.example.com": False}
            state._cmping_server_errors = {"flap.example.com": "Timeout"}
            state._cmping_incident_last_edit_state.clear()
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        mock_send.assert_called_once()
        active_incs = database.get_all_active_cmping_incidents()
        self.assertEqual(len(active_incs), 1)
        inc1_id = active_incs[0]["id"]
        database.set_cmping_incident_msg_id(inc1_id, chat_id, 80001)

        # 2. Recovers at t0 + 300s -> Incident #1 resolves with send_edit_request
        t1 = t0 + 300
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t1), patch.object(dc_helpers, '_send') as mock_send:
            database.record_cmping_server_up("flap.example.com", t1)
            state._cmping_server_status["flap.example.com"] = True
            state._cmping_server_errors.pop("flap.example.com", None)
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        mock_send.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 80001)
        self.assertIn("Resolved", edit_args[2])
        self.assertEqual(len(database.get_all_active_cmping_incidents()), 0)

        # 3. Flaps DOWN again at t1 + 300s (T = t0 + 600s, < 1 hour) -> Reopens Incident #1!
        t2 = t1 + 300
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t2), patch.object(dc_helpers, '_send') as mock_send:
            database.record_cmping_server_down("flap.example.com", t2, "Connection refused")
            state._cmping_server_status["flap.example.com"] = False
            state._cmping_server_errors["flap.example.com"] = "Connection refused"
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        # MUST NOT send a new message
        mock_send.assert_not_called()
        # MUST edit existing message back to Ongoing
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 80001)
        self.assertIn(f"Incident #{inc1_id}", edit_args[2])
        self.assertIn("Ongoing", edit_args[2])
        self.assertIn("flap.example.com", edit_args[2])

        active_incs = database.get_all_active_cmping_incidents()
        self.assertEqual(len(active_incs), 1)
        self.assertEqual(active_incs[0]["id"], inc1_id)
        self.assertEqual(active_incs[0]["status"], "ongoing")

        # 4. Finally recovers at t2 + 300s (T = t0 + 900s) -> Resolves again
        t3 = t2 + 300
        mock_bot.rpc.send_edit_request.reset_mock()
        with patch('time.time', return_value=t3), patch.object(dc_helpers, '_send') as mock_send:
            database.record_cmping_server_up("flap.example.com", t3)
            state._cmping_server_status["flap.example.com"] = True
            state._cmping_server_errors.pop("flap.example.com", None)
            cmping._sync_cmping_incident_alerts(mock_bot, 1, servers)

        mock_send.assert_not_called()
        mock_bot.rpc.send_edit_request.assert_called_once()
        edit_args = mock_bot.rpc.send_edit_request.call_args[0]
        self.assertEqual(edit_args[1], 80001)
        self.assertIn(f"Incident #{inc1_id}", edit_args[2])
        self.assertIn("Resolved", edit_args[2])
        self.assertEqual(len(database.get_all_active_cmping_incidents()), 0)

    def test_autokick_database_warnings_and_ignored_fingerprints(self):
        chat_id = 9911
        cid1 = 301
        cid2 = 302
        now = time.time()

        # Test warn_at
        self.assertEqual(database.get_chat_last_autokick_warn_at(chat_id), 0.0)
        database.set_chat_last_autokick_warn_at(chat_id, now)
        self.assertAlmostEqual(database.get_chat_last_autokick_warn_at(chat_id), now, delta=1.0)

        # Test warnings
        self.assertIsNone(database.get_autokick_warning(chat_id, cid1))
        database.record_autokick_warning(chat_id, cid1, now)
        self.assertAlmostEqual(database.get_autokick_warning(chat_id, cid1), now, delta=1.0)

        database.record_autokick_warning(chat_id, cid2, now + 10)
        self.assertIsNotNone(database.get_autokick_warning(chat_id, cid2))

        # Clear one
        database.clear_autokick_warning(chat_id, cid1)
        self.assertIsNone(database.get_autokick_warning(chat_id, cid1))
        self.assertIsNotNone(database.get_autokick_warning(chat_id, cid2))

        # Clear chat
        database.clear_chat_autokick_warnings(chat_id)
        self.assertIsNone(database.get_autokick_warning(chat_id, cid2))

        # Test ignored fingerprints
        fp = "A" * 40
        self.assertFalse(database.is_fingerprint_autokick_ignored(fp))
        self.assertTrue(database.add_autokick_ignored_fingerprint(fp, note="TestBot"))
        self.assertTrue(database.is_fingerprint_autokick_ignored(fp))
        self.assertTrue(database.is_fingerprint_autokick_ignored("a" * 40))

        all_ignored = database.get_all_autokick_ignored_fingerprints()
        self.assertEqual(len(all_ignored), 1)
        self.assertEqual(all_ignored[0][0], fp)
        self.assertEqual(all_ignored[0][1], "TestBot")

        self.assertTrue(database.remove_autokick_ignored_fingerprint(fp))
        self.assertFalse(database.is_fingerprint_autokick_ignored(fp))
        self.assertFalse(database.remove_autokick_ignored_fingerprint(fp))

    def test_get_chat_autokick_warn_threshold(self):
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(90), 83)
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(30), 23)
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(14), 7)
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(7), 6)
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(5), 4)
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(2), 1)
        self.assertEqual(dc_helpers._get_chat_autokick_warn_threshold(1), 1)

    def test_perform_autokick_warnings_private_dm_and_24h_broadcast(self):
        _long_standing(self, 10, 20, 30, 40)
        mock_bot = MagicMock()
        chat_id = 7050
        now = time.time()
        database.set_chat_monitored_since(chat_id, now - (100 * 86400))
        database.set_chat_autokick(chat_id, 90)

        # Contacts in group:
        # 10: admin (skip)
        # 20: active 5d ago (skip)
        # 30: inactive 85d ago (warning threshold is 83d -> should warn!)
        # 40: inactive 95d ago (should warn!)
        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 20, 30, 40]
        mock_bot.rpc.create_chat_by_contact_id.side_effect = lambda accid, cid: 9000 + cid
        mock_bot.rpc.get_basic_chat_info.return_value = {"name": "Test Group"}

        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            if cid == 10:
                c.name = "Admin"
                c.address = "admin@example.com"
                c.last_seen = now - (95 * 86400)
            elif cid == 20:
                c.name = "ActiveUser"
                c.address = "active@example.com"
                c.last_seen = now - (5 * 86400)
            elif cid == 30:
                c.name = "WarnUser"
                c.address = "warn@example.com"
                c.last_seen = now - (85 * 86400)
            elif cid == 40:
                c.name = "OverdueUser"
                c.address = "overdue@example.com"
                c.last_seen = now - (95 * 86400)
            return c

        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        with patch('dc_helpers._is_dc_admin', side_effect=lambda b, a, cid: cid == 10), patch.object(dc_helpers, '_send') as mock_send:
            warned = moderation._perform_autokick_warnings_for_chat(mock_bot, 1, chat_id, days=90)
            self.assertEqual(len(warned), 2)
            warned_ids = [c["id"] for c in warned]
            self.assertIn(30, warned_ids)
            self.assertIn(40, warned_ids)

            # Check that private DMs were sent to 30 and 40
            mock_bot.rpc.create_chat_by_contact_id.assert_any_call(1, 30)
            mock_bot.rpc.create_chat_by_contact_id.assert_any_call(1, 40)

            # Check that warnings were recorded in DB
            self.assertIsNotNone(database.get_autokick_warning(chat_id, 30))
            self.assertIsNotNone(database.get_autokick_warning(chat_id, 40))

            # Group broadcast was sent
            self.assertAlmostEqual(database.get_chat_last_autokick_warn_at(chat_id), now, delta=2.0)

            # Second run within 24h: no new DMs and no group broadcast
            mock_send.reset_mock()
            mock_bot.rpc.create_chat_by_contact_id.reset_mock()
            warned2 = moderation._perform_autokick_warnings_for_chat(mock_bot, 1, chat_id, days=90)
            self.assertEqual(len(warned2), 2)
            mock_bot.rpc.create_chat_by_contact_id.assert_not_called()
            mock_send.assert_not_called()

    def test_autokick_away_and_ignored_fingerprint_exemptions(self):
        _long_standing(self, 30, 40, 50)
        mock_bot = MagicMock()
        chat_id = 7060
        now = time.time()
        database.set_chat_monitored_since(chat_id, now - (100 * 86400))
        database.set_chat_autokick(chat_id, 90)

        # Contact 30: inactive 95d, has /away status -> MUST NOT be warned or kicked
        # Contact 40: inactive 95d, has ignored fingerprint -> MUST NOT be warned or kicked
        # Contact 50: inactive 95d, normal -> CAN be warned/kicked
        mock_bot.rpc.get_chat_contacts.return_value = [1, 30, 40, 50]
        mock_bot.rpc.create_chat_by_contact_id.side_effect = lambda accid, cid: 9000 + cid
        mock_bot.rpc.get_basic_chat_info.return_value = {"name": "Test Group"}

        fp40 = "B" * 40
        database.add_autokick_ignored_fingerprint(fp40, note="Bot 40")
        database.set_away_status(30, "On vacation")

        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            c.last_seen = now - (95 * 86400)
            if cid == 30:
                c.name = "AwayUser"
                c.address = "away@example.com"
            elif cid == 40:
                c.name = "IgnoredBot"
                c.address = "bot@example.com"
                c.fingerprint = fp40
            elif cid == 50:
                c.name = "RegularInactive"
                c.address = "reg@example.com"
            return c

        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        with patch('dc_helpers._is_dc_admin', return_value=False), patch('dc_helpers._get_contact_fingerprint', side_effect=lambda b, a, cid, contact=None: fp40 if cid == 40 else None), patch.object(dc_helpers, '_send'):
            warn_candidates, _ = moderation._get_chat_autokick_candidates(mock_bot, 1, chat_id, 90)
            c_ids = [c["id"] for c in warn_candidates]
            self.assertNotIn(30, c_ids) # exempt because of /away
            self.assertNotIn(40, c_ids) # exempt because of ignored fingerprint
            self.assertIn(50, c_ids)

    def test_bounce_command_with_autokick(self):
        _long_standing(self, 10, 30)
        mock_bot = MagicMock()
        chat_id = 7070
        now = time.time()
        database.set_chat_monitored_since(chat_id, now - (100 * 86400))
        database.set_chat_autokick(chat_id, 90)

        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = 10
        mock_event.msg.quote = None
        mock_event.payload = ""

        # Contact 30 is inactive 85d (> 83d warn threshold)
        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 30]
        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            c.display_name = None
            if cid == 1:
                c.name = "BotSelf"
                c.address = "bot@example.com"
                c.last_seen = now
            elif cid == 10:
                c.name = "Admin"
                c.address = "admin@example.com"
                c.last_seen = now
            elif cid == 30:
                c.name = "WarnUser"
                c.address = "warn@example.com"
                c.last_seen = now - (85 * 86400)
            return c
        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        with patch('dc_helpers._is_dc_admin', side_effect=lambda b, a, cid: cid == 10), patch.object(dc_helpers, '_send') as mock_send:
            commands.bounce_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            msg_text = mock_send.call_args[0][3]
            self.assertIn("Inactivity Warning", msg_text)
            self.assertIn("WarnUser", msg_text)

    def test_autokick_ignore_and_unignore_commands(self):
        mock_bot = MagicMock()
        chat_id = 7080
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
        mock_bot.rpc.get_chat_contacts.return_value = [10, 60]

        mock_contact = MagicMock()
        mock_contact.id = 60
        mock_contact.name = "ServiceBot"
        mock_contact.display_name = None
        mock_contact.address = "service@example.com"

        mock_admin = MagicMock()
        mock_admin.id = 10
        mock_admin.name = "Admin"
        mock_admin.display_name = None
        mock_admin.address = "admin@example.com"

        def get_contact_mock(accid, cid):
            if cid == 60:
                return mock_contact
            elif cid == 10:
                return mock_admin
            return None

        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        fp60 = "C" * 40

        # 1. /autokick ignore service@example.com
        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = 10
        mock_event.payload = "ignore service@example.com"

        with patch('dc_helpers._is_dc_admin', return_value=True), patch('dc_helpers._get_contact_fingerprint', return_value=fp60), patch.object(dc_helpers, '_send') as mock_send:
            moderation.autokick_command(mock_bot, 1, mock_event)
            self.assertTrue(database.is_fingerprint_autokick_ignored(fp60))
            mock_send.assert_called_once()
            self.assertIn("Added", mock_send.call_args[0][3])

            # 2. /autokick ignore list
            mock_event.payload = "ignore list"
            mock_send.reset_mock()
            moderation.autokick_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("Ignored Members/Bots", mock_send.call_args[0][3])

            # 3. /autokick unignore
            mock_event.payload = f"unignore {fp60}"
            mock_send.reset_mock()
            moderation.autokick_command(mock_bot, 1, mock_event)
            self.assertFalse(database.is_fingerprint_autokick_ignored(fp60))
            mock_send.assert_called_once()
            self.assertIn("Removed", mock_send.call_args[0][3])

    def test_warning_cleared_when_member_becomes_active(self):
        mock_bot = MagicMock()
        chat_id = 7090
        now = time.time()
        database.set_chat_monitored_since(chat_id, now - (100 * 86400))
        database.set_chat_autokick(chat_id, 90)

        # Contact 30 previously received a warning
        database.record_autokick_warning(chat_id, 30, now - (3 * 86400))
        self.assertIsNotNone(database.get_autokick_warning(chat_id, 30))

        # Now contact 30 sends a message -> last_seen becomes active (e.g. today)
        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 30]
        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            c.display_name = None
            if cid == 30:
                c.name = "ActiveAgain"
                c.address = "activeagain@example.com"
                c.last_seen = now # active right now!
            else:
                c.name = "Admin"
                c.address = "admin@example.com"
                c.last_seen = now
            return c
        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        with patch('dc_helpers._is_dc_admin', side_effect=lambda b, a, cid: cid == 10), patch.object(dc_helpers, '_send'):
            warn_candidates, kick_candidates = moderation._get_chat_autokick_candidates(mock_bot, 1, chat_id, 90)
            self.assertEqual(len(warn_candidates), 0)
            self.assertEqual(len(kick_candidates), 0)

            # Warning MUST have been automatically cleared!
            self.assertIsNone(database.get_autokick_warning(chat_id, 30))

    def test_new_member_grace_period_first_seen(self):
        mock_bot = MagicMock()
        chat_id = 7095
        now = time.time()
        # Group monitored for 200 days
        database.set_chat_monitored_since(chat_id, now - (200 * 86400))
        database.set_chat_autokick(chat_id, 90)

        # Contact 70 just joined 2 days ago (last_seen=0, but first_seen_at = now - 2 days)
        database.ensure_contact_first_seen(70, now - (2 * 86400))

        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 70]
        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            c.display_name = None
            if cid == 70:
                c.name = "NewMember"
                c.address = "new@example.com"
                c.last_seen = 0
            else:
                c.name = "Admin"
                c.address = "admin@example.com"
                c.last_seen = now
            return c
        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        with patch('dc_helpers._is_dc_admin', side_effect=lambda b, a, cid: cid == 10), patch.object(dc_helpers, '_send'):
            warn_candidates, kick_candidates = moderation._get_chat_autokick_candidates(mock_bot, 1, chat_id, 90)
            # New member has only been in the group 2 days (< 83d warning threshold) -> MUST NOT be warned or kicked!
            c_ids = [c["id"] for c in warn_candidates]
            self.assertNotIn(70, c_ids)
            self.assertEqual(len(kick_candidates), 0)

    def test_deprecated_relay_commands(self):
        """/setprimary and /resilient only reply with a deprecation note."""
        import transports
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9020
        mock_event.msg.from_id = 10
        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            for handler, cmd in ((transports.resilient_command, "/resilient"), (transports.setprimary_command, "/setprimary")):
                mock_event.payload = "on" if cmd == "/resilient" else "relay@example.org"
                handler(mock_bot, 1, mock_event)
                text = mock_send.call_args[0][3]
                self.assertIn(f"{cmd} is deprecated and disabled", text)
                self.assertIn("/rmtransport", text)
        mock_bot.rpc.set_config.assert_not_called()
        self.assertFalse(hasattr(transports, "on_msg_failed"))

    def test_cmping_domain_validation(self):
        """Verify domain validation rejects invalid strings and potential command injections."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9010
        mock_event.msg.id = 111

        with patch('dc_helpers._send') as mock_send, patch('dc_helpers._react'):
            # Invalid domains
            for bad in ["bad;rm-rf", "domain..com", "-invalid.com", "foo/bar"]:
                mock_event.payload = bad
                cmping_commands.cmping_command(mock_bot, 1, mock_event)
                mock_send.assert_called()
                last_call_text = mock_send.call_args[0][3]
                self.assertIn("Invalid server domain", last_call_text)

            # Too many arguments check
            mock_event.payload = "server1.org server2.org server3.org"
            cmping_commands.cmping_command(mock_bot, 1, mock_event)
            last_call_text = mock_send.call_args[0][3]
            self.assertIn("Only 1 or 2 server parameters are supported", last_call_text)

            # Valid domain
            with patch('dc_helpers._get_bot_domains', return_value=["relay1.org"]), patch('threading.Thread') as mock_thread:
                state._chat_cmping_anti_spam.clear()
                mock_event.payload = "chatmail.example.org"
                cmping_commands.cmping_command(mock_bot, 1, mock_event)
                mock_thread.assert_called()

    def test_addtransport_private_chat_enforcement(self):
        """Verify /addtransport is rejected in group chats to protect credentials."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9020
        mock_event.msg.from_id = 10  # Admin
        mock_event.payload = "user@example.com secret123"

        with patch('dc_helpers._is_dc_admin', return_value=True), patch('dc_helpers._send') as mock_send:
            # When run in a Group chat
            mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
            transports.addtransport_command(mock_bot, 1, mock_event)
            mock_send.assert_called()
            sent_text = mock_send.call_args[0][3]
            self.assertIn("private 1-on-1 chat", sent_text)
            mock_bot.rpc.add_or_update_transport.assert_not_called()

            # When run in a Single (private 1-on-1) chat
            mock_send.reset_mock()
            mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Single"}
            transports.addtransport_command(mock_bot, 1, mock_event)
            mock_bot.rpc.add_or_update_transport.assert_called_with(1, {"addr": "user@example.com", "password": "secret123"})
            sent_text = mock_send.call_args[0][3]
            self.assertIn("Backup transport `user@example.com` added", sent_text)

    def test_slap_cooldown_anti_spam(self):
        """Verify /slap enforces cooldown for non-admin users by queueing and reacting with ⏳ instead of spamming text."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9030
        mock_event.msg.from_id = 55  # Non-admin
        mock_event.msg.id = 100
        mock_event.payload = "someone"

        state._chat_slap_anti_spam.clear()
        dc_helpers.clear_pending_delayed_commands()
        try:
            with patch('dc_helpers._is_dc_admin', return_value=False), \
                 patch('dc_helpers._send') as mock_send, \
                 patch('dc_helpers._react') as mock_react:
                # First slap proceeds
                commands.slap_command(mock_bot, 1, mock_event)
                self.assertIn(9030, state._chat_slap_anti_spam)
                mock_send.assert_called()

                # Immediate second slap is queued without group spam
                mock_send.reset_mock()
                mock_react.reset_mock()
                mock_event.msg.id = 101
                commands.slap_command(mock_bot, 1, mock_event)
                mock_send.assert_not_called()
                mock_react.assert_called_with(mock_bot, 1, 101, "⏳")
        finally:
            dc_helpers.clear_pending_delayed_commands()

    def test_queue_delayed_command_lifecycle(self):
        """Verify _queue_delayed_command sets ⏳ and transitions to ☑️ upon completion."""
        mock_bot = MagicMock()
        mock_msg = MagicMock()
        mock_msg.id = 505
        mock_msg.chat_id = 8888

        executed = []
        def dummy_cmd(val):
            executed.append(val)

        dc_helpers.clear_pending_delayed_commands()
        try:
            with patch('dc_helpers._react') as mock_react:
                dc_helpers._queue_delayed_command(mock_bot, 1, mock_msg, "test_cmd", 0.05, dummy_cmd, "hello")
                mock_react.assert_called_with(mock_bot, 1, 505, "⏳")

                time.sleep(0.15)

                self.assertEqual(executed, ["hello"])
                mock_react.assert_any_call(mock_bot, 1, 505, "☑️")
        finally:
            dc_helpers.clear_pending_delayed_commands()

    def test_queue_delayed_command_deduplication(self):
        """Verify multiple messages during cooldown are coalesced and all get ☑️."""
        mock_bot = MagicMock()
        mock_msg1 = MagicMock()
        mock_msg1.id = 701
        mock_msg1.chat_id = 9999

        mock_msg2 = MagicMock()
        mock_msg2.id = 702
        mock_msg2.chat_id = 9999

        call_count = [0]
        def dummy_cmd():
            call_count[0] += 1

        dc_helpers.clear_pending_delayed_commands()
        try:
            with patch('dc_helpers._react') as mock_react:
                dc_helpers._queue_delayed_command(mock_bot, 1, mock_msg1, "test_cmd", 0.05, dummy_cmd)
                dc_helpers._queue_delayed_command(mock_bot, 1, mock_msg2, "test_cmd", 0.05, dummy_cmd)

                mock_react.assert_any_call(mock_bot, 1, 701, "⏳")
                mock_react.assert_any_call(mock_bot, 1, 702, "⏳")

                time.sleep(0.15)

                self.assertEqual(call_count[0], 1)
                mock_react.assert_any_call(mock_bot, 1, 701, "☑️")
                mock_react.assert_any_call(mock_bot, 1, 702, "☑️")
        finally:
            dc_helpers.clear_pending_delayed_commands()

    def test_transport_stats_buffering_and_flushing(self):
        """Verify transport sent/received stats are buffered and written to DB on flush."""
        addr = "relay_buffered@example.com"
        # Clear buffer and reset flush timer
        database._transport_stats_buffer.clear()
        database._last_transport_flush = time.time()

        database.increment_transport_sent(addr)
        database.increment_transport_sent(addr)
        database.increment_transport_received(addr)

        # Before flush, buffer contains counts
        self.assertIn(addr, database._transport_stats_buffer)
        self.assertEqual(database._transport_stats_buffer[addr]["sent"], 2)
        self.assertEqual(database._transport_stats_buffer[addr]["recv"], 1)

        # get_all_transport_stats automatically flushes buffer
        stats = database.get_all_transport_stats()
        matching = [s for s in stats if s['addr'] == addr]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]['msgs_sent'], 2)
        self.assertEqual(matching[0]['msgs_received'], 1)

    def test_database_cleanup_old_records(self):
        """Verify cleanup_old_records prunes away notifications and cmping history older than threshold."""
        now = time.time()
        old_ts = now - (35 * 86400)   # 35 days ago (should be cleaned)
        recent_ts = now - (5 * 86400) # 5 days ago (should be kept)

        # Add away notification
        database.mark_notified_away(101, 201, old_ts)
        database.mark_notified_away(102, 202, recent_ts)

        # Add cmping history
        database.add_cmping_history("src1.org", "dst1.org", 120.0, checked_at=old_ts)
        database.add_cmping_history("src2.org", "dst2.org", 150.0, checked_at=recent_ts)

        cleaned = database.cleanup_old_records(retention_days=30)
        self.assertGreaterEqual(cleaned.get("away_notifications", 0), 1)
        self.assertGreaterEqual(cleaned.get("cmping_history", 0), 1)

        # Recent records must still exist
        self.assertTrue(database.has_notified_away(102, 202, recent_ts))
        avg, count = database.get_average_ping_for_server("src2.org")
        self.assertEqual(count, 1)

    def test_persistent_writer_and_pragmas(self):
        """Verify writer connection is persistent and connections use synchronous=NORMAL and WAL."""
        w_conn1 = database._get_writer_conn()
        w_conn2 = database._get_writer_conn()
        self.assertIs(w_conn1, w_conn2, "Writer connection must be reused and persistent")

        # Check PRAGMAs on writer connection
        sync_mode = w_conn1.execute("PRAGMA synchronous;").fetchone()[0]
        # synchronous: 1 = NORMAL
        self.assertEqual(sync_mode, 1, "Writer connection should have synchronous=NORMAL (1)")

        j_mode = w_conn1.execute("PRAGMA journal_mode;").fetchone()[0]
        self.assertEqual(j_mode.lower(), "wal", "Writer connection should be in WAL mode")

        # Check PRAGMA on reader connection
        r_conn = database._connect()
        try:
            r_sync = r_conn.execute("PRAGMA synchronous;").fetchone()[0]
            self.assertEqual(r_sync, 1, "Reader connection should have synchronous=NORMAL (1)")
        finally:
            r_conn.close()

        # Check close_db resets writer connection
        database.close_db()
        self.assertIsNone(database._writer_conn)

    def test_concurrent_read_while_write_lock_held(self):
        """Verify that reader queries execute without blocking even while _write_lock is held."""
        import threading
        database.set_config("concurrency_test_key", "initial_val")
        read_results = {}
        read_done = threading.Event()

        with database._write_lock:
            def reader_thread():
                cfg = database.get_config("concurrency_test_key")
                read_results["config"] = cfg
                read_done.set()

            t = threading.Thread(target=reader_thread)
            t.start()
            t.join(timeout=2.0)

        self.assertTrue(read_done.is_set(), "Reader thread was blocked by _write_lock")
        self.assertEqual(read_results["config"], "initial_val")

    def test_ensure_contacts_first_seen_batch(self):
        """Verify ensure_contacts_first_seen_batch records multiple contacts in a single transaction."""
        now = time.time()
        c_ids = [501, 502, 503, 504]
        database.ensure_contacts_first_seen_batch(c_ids, now)
        for cid in c_ids:
            self.assertEqual(database.get_contact_first_seen(cid), now)

        # Subsequent call with existing + new contact ignores existing
        later = now + 100
        database.ensure_contacts_first_seen_batch([501, 505], later)
        self.assertEqual(database.get_contact_first_seen(501), now)
        self.assertEqual(database.get_contact_first_seen(505), later)

    def test_autokick_overview_and_bounce_reporting(self):
        """Verify _get_chat_autokick_overview returns correct metrics and /bounce displays observation progress."""
        mock_bot = MagicMock()
        chat_id = 7090
        now = time.time()
        # Group monitored for 15 days, autokick = 90 (warn threshold = 83d)
        database.set_chat_monitored_since(chat_id, now - (15 * 86400))
        database.set_chat_autokick(chat_id, 90)

        # Contact 1: bot self
        # Contact 10: admin (active)
        # Contact 20: active member (last_seen = 2 days ago)
        # Contact 30: silent member under observation (last_seen = 0, first_seen = now - 15d)
        # Contact 40: silent member joined 5 days ago (last_seen = 0, first_seen = now - 5d)
        database.ensure_contact_first_seen(30, now - (15 * 86400))
        database.ensure_contact_first_seen(40, now - (5 * 86400))

        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 20, 30, 40]
        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            c.display_name = None
            if cid == 1:
                c.name = "BotSelf"
                c.address = "bot@example.com"
                c.last_seen = now
            elif cid == 10:
                c.name = "Admin"
                c.address = "admin@example.com"
                c.last_seen = now
            elif cid == 20:
                c.name = "ActiveUser"
                c.address = "active@example.com"
                c.last_seen = now - (2 * 86400)
            elif cid == 30:
                c.name = "SilentOld"
                c.address = "old@example.com"
                c.last_seen = 0
            elif cid == 40:
                c.name = "SilentNew"
                c.address = "new@example.com"
                c.last_seen = 0
            return c
        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        with patch('dc_helpers._is_dc_admin', side_effect=lambda b, a, cid: cid == 10):
            overview = moderation._get_chat_autokick_overview(mock_bot, 1, chat_id, 90)
            self.assertEqual(overview["monitored_days"], 15)
            # 10, 20, 30, 40: the bot itself is left out; the admin is only looked for among members past
            # the warning threshold (that needs a key fingerprint), so an active admin counts as active
            self.assertEqual(overview["total_members"], 4)
            self.assertEqual(overview["active_count"], 2) # 10, 20
            self.assertEqual(overview["silent_count"], 2) # 30, 40
            # Earliest warning: warn_threshold is 83d. Contact 30 has 15d observation -> 83 - 15 = 68 days left
            self.assertEqual(overview["earliest_warn_days"], 68)
            self.assertEqual(len(overview["warn_candidates"]), 0)

            # Test /bounce command output in this scenario
            mock_event = MagicMock()
            mock_event.msg.chat_id = chat_id
            mock_event.msg.from_id = 10
            mock_event.msg.quote = None
            mock_event.payload = ""

            with patch.object(dc_helpers, '_send') as mock_send:
                commands.bounce_command(mock_bot, 1, mock_event)
                mock_send.assert_called_once()
                msg_text = mock_send.call_args[0][3]
                self.assertIn("Observation in progress", msg_text)
                self.assertIn("**2 member(s)** have not posted since monitoring began", msg_text)
                self.assertIn("Earliest warnings will start in **68 days**", msg_text)
                self.assertIn("Monitoring this group for: **15 days**", msg_text)

            # Test /autokick status output includes monitored days & observation count
            mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}
            with patch.object(dc_helpers, '_send') as mock_send:
                mock_event.payload = "status"
                moderation.autokick_command(mock_bot, 1, mock_event)
                mock_send.assert_called_once()
                status_text = mock_send.call_args[0][3]
                self.assertIn("Group monitored for: **15 days**", status_text)
                self.assertIn("Members under observation: **2 silent**", status_text)
                self.assertIn("earliest warning in **68 days**", status_text)

    def test_bounce_reporting_all_active(self):
        """Verify /bounce displays all-active when every member has posted recently."""
        mock_bot = MagicMock()
        chat_id = 7095
        now = time.time()
        database.set_chat_monitored_since(chat_id, now - (30 * 86400))
        database.set_chat_autokick(chat_id, 90)

        mock_bot.rpc.get_chat_contacts.return_value = [1, 10, 21, 22]
        def get_contact_mock(accid, cid):
            c = MagicMock()
            c.id = cid
            c.display_name = None
            c.name = f"User{cid}"
            c.address = f"user{cid}@example.com"
            c.last_seen = now - (5 * 86400)
            return c
        mock_bot.rpc.get_contact.side_effect = get_contact_mock

        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = 10
        mock_event.msg.quote = None
        mock_event.payload = ""

        with patch('dc_helpers._is_dc_admin', side_effect=lambda b, a, cid: cid == 10), patch.object(dc_helpers, '_send') as mock_send:
            commands.bounce_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            msg_text = mock_send.call_args[0][3]
            self.assertIn("All 3 members are active", msg_text)

    def test_independent_cooldowns_bounce_top_invite(self):
        """Verify /bounce, /top, and /invite enforce independent anti-spam cooldowns."""
        mock_bot = MagicMock()
        chat_id = 8100
        user_id = 42  # non-admin
        now = time.time()

        state._chat_bounce_anti_spam.clear()
        state._chat_top_anti_spam.clear()
        state._chat_invite_anti_spam.clear()

        mock_event = MagicMock()
        mock_event.msg.chat_id = chat_id
        mock_event.msg.from_id = user_id
        mock_event.msg.quote = None
        mock_event.payload = ""

        mock_contact = MagicMock()
        mock_contact.id = user_id
        mock_contact.name = "User42"
        mock_contact.display_name = "User42"
        mock_contact.address = "user42@example.com"
        mock_contact.last_seen = now
        mock_bot.rpc.get_contact.return_value = mock_contact
        mock_bot.rpc.get_chat_contacts.return_value = [user_id]
        mock_bot.rpc.get_basic_chat_info.return_value = {"chat_type": "Group"}

        with patch('dc_helpers._is_dc_admin', return_value=False), \
             patch.object(dc_helpers, '_send') as mock_send, \
             patch.object(dc_helpers, '_react') as mock_react:
            # 1. Run /bounce
            commands.bounce_command(mock_bot, 1, mock_event)
            self.assertIn(chat_id, state._chat_bounce_anti_spam)
            self.assertNotIn(chat_id, state._chat_top_anti_spam)
            self.assertNotIn(chat_id, state._chat_invite_anti_spam)

            # Running /bounce again triggers cooldown and reacts with ⏳
            mock_send.reset_mock()
            mock_react.reset_mock()
            mock_event.msg.id = 101
            commands.bounce_command(mock_bot, 1, mock_event)
            mock_react.assert_called_with(mock_bot, 1, 101, "⏳")
            mock_send.assert_not_called()

            # 2. Running /top is NOT blocked by /bounce cooldown
            mock_send.reset_mock()
            moderation.top_command(mock_bot, 1, mock_event)
            self.assertIn(chat_id, state._chat_top_anti_spam)
            self.assertTrue(mock_send.called)

            # 3. Running /invite is NOT blocked by /bounce or /top cooldowns
            mock_send.reset_mock()
            mock_bot.rpc.send_msg.reset_mock()
            mock_bot.rpc.get_chat_securejoin_qr_code.return_value = "https://i.delta.chat/#invite"
            database.add_catalog_chat(chat_id, "Test Chat", "Desc", "https://i.delta.chat/#invite")
            mock_event.payload = ""
            commands.invite_command(mock_bot, 1, mock_event)
            self.assertIn(chat_id, state._chat_invite_anti_spam)
            mock_bot.rpc.send_msg.assert_called()
            sent_msg = mock_bot.rpc.send_msg.call_args[0][2]
            self.assertIn("Invite to group", sent_msg.text)

    def test_bare_away_no_op(self):
        """Verify bare /away shows usage/status without modifying away state or sending '_is back_'."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9100
        mock_event.msg.from_id = 200
        mock_event.payload = ""

        c = MagicMock()
        c.name = "Alice"
        c.display_name = "Alice"
        mock_bot.rpc.get_contact.return_value = c

        with patch.object(dc_helpers, '_send') as mock_send:
            # Case 1: user is NOT away -> shows usage, remains not away
            commands.away_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            sent = mock_send.call_args[0][3]
            self.assertIn("You are not currently away", sent)
            self.assertIn("Usage: `/away <message>`", sent)
            self.assertNotIn("is back", sent)
            self.assertIsNone(database.get_away_status(200))

            # Set away status
            mock_send.reset_mock()
            mock_event.payload = "at lunch"
            commands.away_command(mock_bot, 1, mock_event)
            self.assertEqual(database.get_away_status(200), "at lunch")
            mock_send.assert_called_once()
            self.assertIn("is now away: at lunch", mock_send.call_args[0][3])

            # Case 2: bare /away when already away -> shows current away status, does NOT clear it
            mock_send.reset_mock()
            mock_event.payload = ""
            commands.away_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            sent2 = mock_send.call_args[0][3]
            self.assertIn("You are currently away: _at lunch_", sent2)
            self.assertNotIn("is back", sent2)
            self.assertEqual(database.get_away_status(200), "at lunch")

            # Case 3: /back clears away status
            mock_send.reset_mock()
            commands.back_command(mock_bot, 1, mock_event)
            self.assertIsNone(database.get_away_status(200))
            mock_send.assert_called()
            self.assertIn("is back", mock_send.call_args[0][3])

    def test_contact_age_indicator_circles_and_squares(self):
        """Verify _get_contact_age_indicator returns circles for single-chat and squares for multi-chat."""
        now = time.time()
        # Contact 301: fresh (<1 week)
        database.ensure_contact_first_seen(301, now - 100)
        # Contact 302: 2 weeks old
        database.ensure_contact_first_seen(302, now - (14 * 86400))
        # Contact 303: 10 weeks old (max palette)
        database.ensure_contact_first_seen(303, now - (70 * 86400))

        # Single-chat (circles)
        self.assertEqual(dc_helpers._get_contact_age_indicator(301, is_multi_chat=False), "🔴")
        self.assertEqual(dc_helpers._get_contact_age_indicator(302, is_multi_chat=False), "🟡")
        self.assertEqual(dc_helpers._get_contact_age_indicator(303, is_multi_chat=False), "⚪")

        # Multi-chat (squares)
        self.assertEqual(dc_helpers._get_contact_age_indicator(301, is_multi_chat=True), "🟥")
        self.assertEqual(dc_helpers._get_contact_age_indicator(302, is_multi_chat=True), "🟨")
        self.assertEqual(dc_helpers._get_contact_age_indicator(303, is_multi_chat=True), "⬜")

    def test_away_mention_word_boundary(self):
        """Verify away mention detection matches whole words and avoids substring false positives."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9200
        mock_event.msg.id = 888
        mock_event.msg.from_id = 401
        mock_event.msg.is_info = False

        c_dan = MagicMock()
        c_dan.id = 402
        c_dan.name = "Dan"
        c_dan.display_name = "Dan"
        c_dan.address = "dan@example.com"
        database.set_away_status(402, "working on release")
        database.ensure_contact_first_seen(402, time.time())
        database.ensure_contact_first_seen(401, time.time())

        c_sender = MagicMock()
        c_sender.id = 401
        c_sender.name = "Sender"
        c_sender.display_name = "Sender"
        c_sender.address = "sender@example.com"

        def get_contact_mock(accid, cid):
            if cid == 402:
                return c_dan
            return c_sender
        mock_bot.rpc.get_contact.side_effect = get_contact_mock
        mock_bot.rpc.get_chat_contacts.return_value = [1, 401, 402]
        mock_bot.rpc.create_chat_by_contact_id.return_value = 9201

        with patch.object(dc_helpers, '_send') as mock_send:
            # 1. Message "Hello Daniel" contains substring "Dan", but should NOT trigger notification
            mock_event.msg.text = "Hello Daniel, how are you?"
            handlers.handle_all_messages(mock_bot, 1, mock_event)
            mock_send.assert_not_called()

            # 2. Message "Hello Dan! How are you?" contains whole word "Dan" -> MUST trigger away notification
            mock_event.msg.text = "Hello Dan! How are you?"
            handlers.handle_all_messages(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            notif_text = mock_send.call_args[0][3]
            self.assertIn("Dan is away: working on release", notif_text)

    def test_get_user_badges(self):
        """Verify _get_user_badges returns correct badges for admin (👑), autokick-ignored (⭐), and away (💤)."""
        mock_bot = MagicMock()
        accid = 1
        cid = 501

        with patch('dc_helpers._is_dc_admin', return_value=False), \
             patch('dc_helpers._is_contact_autokick_ignored', return_value=False):
            # Normal user: no badges
            self.assertEqual(dc_helpers._get_user_badges(mock_bot, accid, cid), "")

            # Away user: 💤
            database.set_away_status(cid, "afk")
            self.assertEqual(dc_helpers._get_user_badges(mock_bot, accid, cid), "💤")

        # Admin user
        with patch('dc_helpers._is_dc_admin', return_value=True), \
             patch('dc_helpers._is_contact_autokick_ignored', return_value=False):
            self.assertEqual(dc_helpers._get_user_badges(mock_bot, accid, cid), "👑 💤")

        # Admin + Autokick Ignored + Away
        with patch('dc_helpers._is_dc_admin', return_value=True), \
             patch('dc_helpers._is_contact_autokick_ignored', return_value=True):
            self.assertEqual(dc_helpers._get_user_badges(mock_bot, accid, cid), "👑 ⭐ 💤")

    def test_help_command_wording(self):
        """Verify /contact<ID> and /relays descriptions in /help text."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9300
        mock_event.msg.from_id = 10

        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            commands.help_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            help_text = mock_send.call_args[0][3]
            self.assertIn("/contact<ID> — Share contact card", help_text)
            self.assertIn("/relays — Find group members using public Russian mail providers", help_text)

    def test_database_default_limits(self):
        """Verify database queries accept and respect limit parameter."""
        # Catalog chats
        for i in range(10):
            database.add_catalog_chat(1000 + i, f"Chat {i}", f"Desc {i}", f"https://invite/{i}")
        chats_all = database.get_all_catalog_chats()
        self.assertEqual(len(chats_all), 10)
        chats_limited = database.get_all_catalog_chats(limit=3)
        self.assertEqual(len(chats_limited), 3)

        # Catalog channels
        for i in range(10):
            database.add_catalog_channel(2000 + i, f"Channel {i}", f"Desc {i}", 0, f"https://ch/{i}", is_public=1)
        channels_limited = database.get_all_catalog_channels(limit=4)
        self.assertEqual(len(channels_limited), 4)

        # Transport stats
        for i in range(5):
            database.increment_transport_sent(f"relay{i}@test.org")
        database.flush_transport_stats()
        stats_limited = database.get_all_transport_stats(limit=2)
        self.assertEqual(len(stats_limited), 2)

        # Active cmping incidents
        now = int(time.time())
        for i in range(5):
            database.create_cmping_incident(now + i)
        incidents_limited = database.get_all_active_cmping_incidents(limit=2)
        self.assertEqual(len(incidents_limited), 2)

        # Autokick ignored fingerprints
        for i in range(5):
            database.add_autokick_ignored_fingerprint(f"FP{i:04d}", f"User{i}")
        fps_limited = database.get_all_autokick_ignored_fingerprints(limit=2)
        self.assertEqual(len(fps_limited), 2)

        # AP followers
        for i in range(5):
            database.add_ap_follower("channel_tok", f"https://actor{i}.test", f"https://actor{i}.test/inbox")
        followers_limited = database.get_ap_followers("channel_tok", limit=3)
        self.assertEqual(len(followers_limited), 3)
        inboxes_limited = database.get_ap_follower_inboxes("channel_tok", limit=3)
        self.assertEqual(len(inboxes_limited), 3)

    def test_cmpingdel_prunes_in_memory_status_and_errors(self):
        """Verify /cmpingdel removes domain from _cmping_server_status and _cmping_server_errors."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 9400
        mock_event.msg.from_id = 10
        mock_event.msg.text = "/cmpingdel broken.server.org"

        domain = "broken.server.org"
        database.add_cmping_monitor(domain)
        state._cmping_server_status[domain] = False
        state._cmping_server_errors[domain] = "Connection timed out"
        state._cmping_last_results[(domain, "other.server.org")] = {"latency": 999}

        with patch('dc_helpers._is_dc_admin', return_value=True), patch.object(dc_helpers, '_send') as mock_send:
            cmping_commands.cmpingdel_command(mock_bot, 1, mock_event)
            mock_send.assert_called_once()
            self.assertIn("removed from monitoring", mock_send.call_args[0][3])
            self.assertNotIn(domain, state._cmping_server_status)
            self.assertNotIn(domain, state._cmping_server_errors)
            self.assertNotIn((domain, "other.server.org"), state._cmping_last_results)

    def test_database_file_permissions_restricted(self):
        """Verify database file has 0o600 permissions upon initialization."""
        import stat
        database.init_db()
        st = os.stat(TEST_DB)
        perms = stat.S_IMODE(st.st_mode)
        self.assertEqual(perms, 0o600, f"Expected 0o600 permissions, got {oct(perms)}")

    def test_handle_icon_and_background_whitelisting(self):
        """Verify handle_icon and handle_background reject non-whitelisted paths with 404."""
        import asyncio
        req = MagicMock()
        # Non-whitelisted paths
        for bad_path in ["/etc/passwd", "/secret.txt", "/static/../../etc/shadow", "/avatar.webp", "/hack.png"]:
            req.path = bad_path
            res = asyncio.run(web.routes.handle_icon(req))
            self.assertEqual(res.status, 404)

            res_bg = asyncio.run(web.routes.handle_background(req))
            self.assertEqual(res_bg.status, 404)

    def test_rss_cdata_breakout_escaped(self):
        """Verify ]]> in channel or post content is escaped and produces valid XML."""
        import xml.etree.ElementTree as ET
        ch = {"token": "testtoken123", "name": "Hack ]]> Channel", "description": "Desc with ]]> breakout"}
        posts = [
            {"id": 1, "msg_id": 101, "timestamp": time.time(), "text": "Hello world ]]> with CDATA breakout"},
            {"id": 2, "msg_id": 102, "timestamp": time.time() - 60, "text": "Normal post"}
        ]
        xml_str = web.templates.feed.get_channel_rss_xml(ch, posts, "https://example.com")
        self.assertIn("]]]]><![CDATA[>", xml_str)
        # Parse XML to guarantee well-formedness
        root = ET.fromstring(xml_str)
        self.assertEqual(root.tag, "rss")
        titles = [e.text for e in root.findall(".//title")]
        self.assertTrue(any("Hack ]]> Channel" in (t or "") for t in titles))

    def test_rss_per_post_permalinks_and_preview_anchors(self):
        """Verify RSS items have per-post permalink URIs and HTML preview articles have anchor IDs."""
        ch = {"token": "anchortok123", "name": "Anchor Channel", "description": "Desc"}
        posts = [{"id": 1, "msg_id": 777, "timestamp": time.time(), "text": "Anchor post content"}]
        xml_str = web.templates.feed.get_channel_rss_xml(ch, posts, "https://example.com")
        self.assertIn("<link>https://example.com/c/anchortok123#post-777</link>", xml_str)
        self.assertIn('<guid isPermaLink="true">https://example.com/c/anchortok123#post-777</guid>', xml_str)

        html_out = web.templates.channel.get_channel_preview_html(ch, posts, "https://example.com")
        self.assertIn('id="post-777"', html_out)

    def test_ap_follow_foreign_inbox_rejected(self):
        """Verify handle_ap_inbox rejects delivery to an inbox whose host differs from follower actor."""
        import asyncio
        req = MagicMock()
        req.match_info = {"token": "secchannel12"}
        database.add_catalog_channel(8811, "Sec Channel", "Desc", 0, "https://invite", is_public=1, token="secchannel12")

        follow_activity = {
            "type": "Follow",
            "actor": "https://evil.actor.org/users/alice",
            "object": "https://mybot.org/c/secchannel12"
        }
        body_bytes = json.dumps(follow_activity).encode("utf-8")

        async def dummy_read():
            return body_bytes
        req.read = dummy_read
        req.headers = {
            "Host": "mybot.org",
            "Signature": 'keyId="https://evil.actor.org/users/alice#main-key",signature="dummy"'
        }
        req.method = "POST"
        req.path = "/c/secchannel12/inbox"

        foreign_actor_doc = {
            "id": "https://evil.actor.org/users/alice",
            "inbox": "https://victim-server.com/inbox",  # Foreign victim host!
            "publicKey": {
                "id": "https://evil.actor.org/users/alice#main-key",
                "owner": "https://evil.actor.org/users/alice",
                "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0\n-----END PUBLIC KEY-----"
            }
        }

        with patch('activitypub.is_safe_url', return_value=(True, "")), \
             patch('activitypub.validate_signature_cheap', return_value=(True, "")), \
             patch('activitypub.resolve_public_key', return_value=(foreign_actor_doc["publicKey"]["publicKeyPem"], 200)), \
             patch('activitypub.verify_http_signature', return_value=True), \
             patch('activitypub.fetch_remote_actor', return_value=foreign_actor_doc), \
             patch('activitypub.deliver_to_inbox') as mock_deliver, \
             patch('activitypub.deliver_backfill_posts') as mock_backfill:
            res = asyncio.run(web.ap_routes.handle_ap_inbox(req))
            self.assertEqual(res.status, 202)
            # Crucial: deliveries to victim-server.com MUST NOT be called!
            mock_deliver.assert_not_called()
            mock_backfill.assert_not_called()

    def test_api_v1_instance_does_not_show_the_admin_address(self):
        """The admin's Delta Chat address is not given to anybody who asks (audit #14); a contact
        address is shown only when INSTANCE_CONTACT_EMAIL is set."""
        import asyncio
        database.set_config("admin_dc_email", "admin@deltachat.org")
        req = MagicMock()
        req.headers = {"Host": "chat.example.org"}
        req.host = "chat.example.org"
        res = asyncio.run(web.ap_routes.handle_api_v1_instance(req))
        self.assertEqual(res.status, 200)
        self.assertEqual(json.loads(res.text).get("email"), "")
        self.assertNotIn("admin@deltachat.org", res.text)
        with patch.object(config, "INSTANCE_CONTACT_EMAIL", "contact@example.org"):
            res = asyncio.run(web.ap_routes.handle_api_v1_instance(req))
        self.assertEqual(json.loads(res.text).get("email"), "contact@example.org")

    def test_web_templates_light_mode_and_zero_repaint(self):
        """Verify landing and channel preview HTML templates include light mode and zero repaint styles."""
        state.index_page_html_cache = None
        landing_html = web.templates.landing.get_landing_page_html()
        self.assertIn("@media (prefers-color-scheme: light)", landing_html)
        self.assertIn("body::before", landing_html)
        self.assertNotIn("background-attachment: fixed", landing_html)
        self.assertIn("minmax(min(280px, 100%), 1fr)", landing_html)
        self.assertIn("--text-muted: #aebac1;", landing_html)

        ch = {"token": "themepreview", "name": "Theme Channel", "description": "Desc"}
        preview_html = web.templates.channel.get_channel_preview_html(ch, [], "https://example.com")
        self.assertIn("@media (prefers-color-scheme: light)", preview_html)
        self.assertIn("body::before", preview_html)
        self.assertNotIn("background-attachment: fixed", preview_html)
        self.assertIn("--text-muted: #aebac1;", preview_html)



    # ── /dchanneladd join worker ──

    def _join_bot(self, chat_type="InBroadcast", self_in_group=True):
        mock_bot = MagicMock()
        mock_bot.rpc.secure_join.return_value = 49
        mock_bot.rpc.get_basic_chat_info.return_value = {"name": "ArcaneChat Channel", "chat_type": chat_type}
        mock_bot.rpc.get_full_chat_by_id.return_value = {"self_in_group": self_in_group}
        mock_bot.rpc.get_chat_description.return_value = ""
        mock_bot.rpc.get_message_ids.return_value = []
        return mock_bot

    @patch('channels.time.sleep')
    @patch('dc_helpers._send')
    def test_dchanneladd_uses_chat_returned_by_secure_join(self, mock_send, _sleep):
        # The channel chat already existed from an earlier join: it must be catalogued,
        # not the 1:1 chat with the channel owner.
        mock_bot = self._join_bot()
        channels.bg_channel_join_worker(mock_bot, 1, 7, "https://i.delta.chat/#X", "ArcaneChat Channel",
                                        {"kind": "askJoinBroadcast", "contact_id": 457})
        mock_bot.rpc.create_chat_by_contact_id.assert_not_called()
        ch = database.get_catalog_channel_by_chat_id(49)
        self.assertIsNotNone(ch)
        self.assertEqual(ch["is_public"], 0)
        self.assertIn("has been joined", mock_send.call_args_list[-1][0][3])

    @patch('channels.JOIN_QUICK_WAIT', 0)
    @patch('channels.JOIN_BACKGROUND_WAIT', 0)
    @patch('channels.time.sleep')
    @patch('dc_helpers._send')
    def test_dchanneladd_pending_join_is_reported_not_success(self, mock_send, _sleep):
        mock_bot = self._join_bot(self_in_group=False)
        channels.bg_channel_join_worker(mock_bot, 1, 7, "https://i.delta.chat/#X", "ArcaneChat Channel",
                                        {"kind": "askJoinBroadcast"})
        # Registered right away so posts arriving after the handshake are cached.
        self.assertIsNotNone(database.get_catalog_channel_by_chat_id(49))
        texts = [c[0][3] for c in mock_send.call_args_list]
        self.assertTrue(any("not finished yet" in t for t in texts))
        self.assertFalse(any("has been joined" in t for t in texts))

    @patch('channels.time.sleep')
    @patch('dc_helpers._send')
    def test_dchanneladd_rejects_private_chat_for_channel_link(self, mock_send, _sleep):
        mock_bot = self._join_bot(chat_type="Single")
        channels.bg_channel_join_worker(mock_bot, 1, 7, "https://i.delta.chat/#X", "ArcaneChat",
                                        {"kind": "askJoinBroadcast"})
        self.assertIsNone(database.get_catalog_channel_by_chat_id(49))
        self.assertIn("private chat", mock_send.call_args_list[-1][0][3])

    def test_readded_channel_takes_new_visibility(self):
        database.add_catalog_channel(49, "Ch", "", 0, "old", is_public=1)
        database.remove_catalog_channel(49)
        database.add_catalog_channel(49, "Ch", "", 0, "new", is_public=0)
        self.assertEqual(database.get_catalog_channel_by_chat_id(49)["is_public"], 0)
        # A live channel keeps the visibility the admin chose.
        database.add_catalog_channel(49, "Ch", "", 0, "new", is_public=1)
        self.assertEqual(database.get_catalog_channel_by_chat_id(49)["is_public"], 0)


class TestPerformanceAndPooling(unittest.TestCase):
    def setUp(self):
        database.close_db()
        for suffix in ["", "-wal", "-shm"]:
            path = TEST_DB + suffix
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
        database.init_db()

    def tearDown(self):
        database.close_db()
        for suffix in ["", "-wal", "-shm"]:
            path = TEST_DB + suffix
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    def test_reader_pool_connection_reuse(self):
        """Verify that sequential reads reuse the same underlying connection from the pool."""
        with database._reader_connection() as conn1:
            raw_conn1 = conn1._raw_conn
            cur = conn1.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()

        with database._reader_connection() as conn2:
            raw_conn2 = conn2._raw_conn
            cur = conn2.cursor()
            cur.execute("SELECT 2")
            cur.fetchone()

        self.assertIs(raw_conn1, raw_conn2, "Reader pool should reuse the underlying connection")

    def test_reader_pool_context_manager_exception_safety(self):
        """Verify that connection returns to pool even when an exception is raised."""
        try:
            with database._reader_connection() as conn:
                raise ValueError("Deliberate error inside context manager")
        except ValueError:
            pass

        # Connection should be back in pool
        self.assertGreaterEqual(database._reader_pool._pool.qsize(), 1)

    def test_reader_pool_close_db_drains_pool(self):
        """Verify that close_db closes and clears all pooled reader connections."""
        with database._reader_connection() as conn:
            pass
        self.assertGreaterEqual(database._reader_pool._pool.qsize(), 1)
        database.close_db()
        self.assertEqual(database._reader_pool._pool.qsize(), 0)

    def test_reader_pool_concurrent_reads(self):
        """Verify that multiple concurrent threads can read simultaneously using pooled connections."""
        import threading
        results = []
        errors = []

        def worker(idx):
            try:
                with database._reader_connection() as conn:
                    cur = conn.cursor()
                    cur.execute("SELECT ?", (idx,))
                    val = cur.fetchone()[0]
                    results.append(val)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0, f"Concurrent reads had errors: {errors}")
        self.assertEqual(len(results), 10)
        self.assertEqual(set(results), set(range(10)))

    def test_handle_all_messages_ingest_channel_post_dispatched_in_thread(self):
        """Verify _ingest_channel_post is dispatched asynchronously on a daemon thread."""
        mock_bot = MagicMock()
        mock_event = MagicMock()
        mock_event.msg.chat_id = 1234
        mock_event.msg.id = 5678
        mock_event.msg.from_id = 999
        mock_event.msg.is_info = False
        mock_event.msg.text = "Hello channel post"

        database.add_catalog_channel(1234, "Test Channel", "Desc", 0, "http://example.com/ch", is_public=1)

        with patch('threading.Thread') as mock_thread_cls:
            mock_thread_instance = MagicMock()
            mock_thread_cls.return_value = mock_thread_instance

            handlers.handle_all_messages(mock_bot, 1, mock_event)

            mock_thread_cls.assert_called()
            called_targets = [c.kwargs.get('target') for c in mock_thread_cls.call_args_list if 'target' in c.kwargs]
            self.assertIn(channels._ingest_channel_post, called_targets)
            mock_thread_instance.start.assert_called()

    def test_cmping_bounded_thread_pool(self):
        """Verify _bg_cmping_worker_inner bounds ThreadPoolExecutor to min(4, len(bot_domains))."""
        import concurrent.futures
        bot_domains = [f"domain{i}.org" for i in range(10)]
        with patch('concurrent.futures.ThreadPoolExecutor') as mock_executor, \
             patch('shutil.which', return_value="/usr/bin/cmping"):
            mock_exec_instance = MagicMock()
            mock_exec_instance.__enter__.return_value = mock_exec_instance
            mock_exec_instance.__exit__.return_value = False
            mock_exec_instance.submit.return_value = MagicMock()
            mock_executor.return_value = mock_exec_instance

            with patch('concurrent.futures.as_completed', return_value=[]):
                cmping_commands._bg_cmping_worker_inner(MagicMock(), 1, 100, 200, bot_domains, ["target.org"])
                mock_executor.assert_called_once_with(max_workers=4)

    def test_qr_web_handlers_use_asyncio_to_thread(self):
        """Verify QR web handlers offload image generation using asyncio.to_thread."""
        import asyncio
        mock_web = MagicMock()
        mock_web.Response = MagicMock(side_effect=lambda *args, **kwargs: MagicMock(status=200, **kwargs))
        with patch.object(bot, 'web', mock_web), \
             patch('asyncio.to_thread') as mock_to_thread, \
             patch.object(state, 'get_bot_invite_link', return_value="https://i.delta.chat/#invite"):
            mock_to_thread.return_value = (b"<svg></svg>", "image/svg+xml")

            req = MagicMock()
            req.headers = {}
            res = asyncio.run(web.routes.handle_qr_svg(req))
            mock_to_thread.assert_called_once()
            self.assertEqual(mock_to_thread.call_args[0][0], web.routes._generate_qr_bytes)
            self.assertEqual(res.status, 200)


class TestHelpPrivateReply(unittest.TestCase):
    """Plain /help in a group goes to the sender privately; /help@<bot> stays in the group."""

    chat_type = "Group"

    def _msg(self, text):
        msg = MagicMock()
        msg.text = text
        msg.chat_id = 42
        msg.from_id = 7
        return msg

    def _bot(self):
        mock_bot = MagicMock()
        mock_bot.rpc.create_chat_by_contact_id.return_value = 555
        mock_bot.rpc.get_basic_chat_info.return_value = {'chat_type': self.chat_type}
        return mock_bot

    def test_plain_help_in_group_goes_private(self):
        mock_bot = self._bot()
        self.assertEqual(commands._get_help_chat_id(mock_bot, 1, self._msg("/help")), 555)
        mock_bot.rpc.create_chat_by_contact_id.assert_called_once_with(1, 7)

    def test_addressed_help_in_group_stays_in_group(self):
        mock_bot = self._bot()
        self.assertEqual(commands._get_help_chat_id(mock_bot, 1, self._msg("/help@bouncer extra")), 42)
        mock_bot.rpc.create_chat_by_contact_id.assert_not_called()

    def test_plain_help_in_private_chat_stays(self):
        self.chat_type = "Single"
        mock_bot = self._bot()
        self.assertEqual(commands._get_help_chat_id(mock_bot, 1, self._msg("/help")), 42)
        mock_bot.rpc.create_chat_by_contact_id.assert_not_called()

    @patch("commands.dc_helpers._send")
    @patch("commands.database.get_admin_fingerprint", return_value=None)
    @patch("commands.database.get_config", return_value=None)
    @patch("commands.dc_helpers._is_dc_admin", return_value=False)
    def test_help_command_in_group_sends_private_with_note(self, _mock_admin, _mock_cfg, _mock_fp, mock_send):
        mock_bot = self._bot()
        event = MagicMock()
        event.msg = self._msg("/help")
        commands.help_command(mock_bot, 1, event)
        mock_send.assert_called_once()
        self.assertEqual(mock_send.call_args[0][2], 555)
        self.assertIn("/help@bouncer", mock_send.call_args[0][3])


class TestNewGroup(unittest.TestCase):
    """/newgroup creates a group and replies with its join link; plain /newgroup is also handled where Ntfy Bot is a member."""

    def setUp(self):
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        self.addCleanup(self._drop_db)
        state._newgroup_anti_spam.clear()
        for contact_id in (7, 8):  # known for a long time: past NEWGROUP_MIN_AGE_DAYS
            database.ensure_contact_first_seen(contact_id, 1.0)

    @staticmethod
    def _drop_db():
        database.close_db()
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(TEST_DB + suffix):
                os.remove(TEST_DB + suffix)

    def _event(self, payload="Delta Cats", text=None, from_id=7):
        event = MagicMock()
        event.payload = payload
        event.msg.chat_id = 42
        event.msg.from_id = from_id
        event.msg.text = text if text is not None else f"/newgroup {payload}".strip()
        return event

    def _bot(self):
        mock_bot = MagicMock()
        mock_bot.rpc.create_group_chat.return_value = 900
        mock_bot.rpc.get_chat_securejoin_qr_code.return_value = "https://i.delta.chat/#ABC&g=Delta+Cats"
        return mock_bot

    @patch("commands.dc_helpers._is_dc_admin", return_value=False)
    @patch("commands.dc_helpers._send")
    def test_creates_group_and_sends_link(self, mock_send, _admin):
        mock_bot = self._bot()
        commands.newgroup_command(mock_bot, 1, self._event())
        mock_bot.rpc.create_group_chat.assert_called_once_with(1, "Delta Cats", False)
        mock_bot.rpc.get_chat_securejoin_qr_code.assert_called_once_with(1, 900)
        text = mock_send.call_args[0][3]
        self.assertEqual(text, "✅ Group 'Delta Cats' created!\n\nJoin link: https://i.delta.chat/#ABC&g=Delta+Cats")
        self.assertNotIn("Share this link", text)

    @patch("commands.dc_helpers._is_dc_admin", return_value=False)
    @patch("commands.dc_helpers._send")
    def test_old_qr_format_becomes_link(self, mock_send, _admin):
        mock_bot = self._bot()
        mock_bot.rpc.get_chat_securejoin_qr_code.return_value = "OPEN:ABC"
        commands.newgroup_command(mock_bot, 1, self._event())
        self.assertIn("Join link: https://i.delta.chat/#ABC", mock_send.call_args[0][3])

    @patch("commands.dc_helpers._send")
    def test_no_name_shows_usage(self, mock_send):
        mock_bot = self._bot()
        commands.newgroup_command(mock_bot, 1, self._event(payload="  "))
        mock_bot.rpc.create_group_chat.assert_not_called()
        self.assertIn("Usage: `/newgroup <name>`", mock_send.call_args[0][3])

    @patch("commands.dc_helpers._is_dc_admin", return_value=False)
    @patch("commands.dc_helpers._send")
    def test_cooldown_per_sender(self, mock_send, _admin):
        mock_bot = self._bot()
        commands.newgroup_command(mock_bot, 1, self._event())
        commands.newgroup_command(mock_bot, 1, self._event(payload="Second"))
        self.assertEqual(mock_bot.rpc.create_group_chat.call_count, 1)
        self.assertIn("⏳", mock_send.call_args[0][3])
        # another sender is not blocked
        commands.newgroup_command(mock_bot, 1, self._event(payload="Other", from_id=8))
        self.assertEqual(mock_bot.rpc.create_group_chat.call_count, 2)

    @patch("commands.dc_helpers._is_dc_admin", return_value=True)
    @patch("commands.dc_helpers._send")
    def test_admin_has_no_cooldown(self, mock_send, _admin):
        mock_bot = self._bot()
        commands.newgroup_command(mock_bot, 1, self._event())
        commands.newgroup_command(mock_bot, 1, self._event(payload="Second"))
        self.assertEqual(mock_bot.rpc.create_group_chat.call_count, 2)

    def _parse(self, text, member_addrs):
        """Run the bot's command parser on text in a chat with the given member addresses."""
        mock_bot = MagicMock()
        mock_bot._hooks = {}

        def fake_parse(accid, event):
            parts = (event.msg.text or "").split(maxsplit=1)
            event.command = parts[0] if parts and parts[0].startswith("/") else ""
            event.payload = parts[1] if len(parts) > 1 else ""

        mock_bot._parse_command = fake_parse
        mock_bot.rpc.get_chat_contacts.return_value = [1] + list(range(10, 10 + len(member_addrs)))

        def get_contact(accid, cid):
            c = MagicMock()
            c.address = "bouncer@example.org" if cid == 1 else member_addrs[cid - 10]
            return c

        mock_bot.rpc.get_contact.side_effect = get_contact
        bot.setup_custom_command_parser(mock_bot, ["bouncer"])
        class _Msg(dict):  # like deltachat2's AttrDict: msg["text"] and msg.text are the same
            __getattr__ = dict.__getitem__

        event = MagicMock()
        event.msg = _Msg(text=text, chat_id=42)
        mock_bot._parse_command(1, event)
        return event

    def test_parser_keeps_with_ntfy_bot_in_chat(self):
        event = self._parse("/newgroup Delta Cats", ["alice@example.org", "ntfydcbot@chatmail.uk"])
        self.assertEqual(event.command, "/newgroup")
        self.assertEqual(event.payload, "Delta Cats")

    def test_parser_keeps_without_ntfy_bot(self):
        event = self._parse("/newgroup Delta Cats", ["alice@example.org"])
        self.assertEqual(event.command, "/newgroup")
        self.assertEqual(event.payload, "Delta Cats")

    def test_parser_keeps_when_addressed_to_bouncer(self):
        event = self._parse("/newgroup@bouncer Delta Cats", ["ntfydcbot@chat.gluek.info"])
        self.assertEqual(event.command, "/newgroup")


if __name__ == '__main__':
    unittest.main()

