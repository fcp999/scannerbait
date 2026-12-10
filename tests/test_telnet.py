"""Drive the telnet solar controller over a real socket.

The controller is only convincing if a session that turns output down reads
30% back afterwards, so these tests assert on observable console output rather
than on the module's internal state.
"""

import socket
import threading
import time
import unittest

import telnet


class TelnetConsoleTests(unittest.TestCase):
    def setUp(self):
        telnet.STATE.update({
            "ac_output_limit_percent": telnet.PLANT_BASE_LIMIT_PERCENT,
            "ac_max_output_w": 5000,
            "active_power_w": 3980,
            "grid_connected": True,
            "remote_shutdown": False,
            "last_command": None,
            "internal_temp_c": telnet.TEMP_BASE_C,
            # A thermal test latches this; without the reset every later test
            # starts on a derated, faulted plant.
            "fault": 0,
            "dc_inputs": [2085, 2040],
            "grid_hz": 60.01,
        })
        self.events = []
        # Per-client tiering is keyed by IP, and every test connects from
        # 127.0.0.1, so a client promoted to `control` in one test would stay
        # promoted in the next. Reset it with the plant state.
        telnet.SESSIONS.clear()
        self.stop = threading.Event()
        self.listener = telnet.create_listener(0, host="127.0.0.1")
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(
            target=telnet.serve,
            args=(self.listener, self._log, self.stop),
            daemon=True,
        )
        self.thread.start()

    def tearDown(self):
        self.stop.set()
        self.thread.join(2)
        self.listener.close()

    def _log(self, event, **fields):
        self.events.append((event, fields))

    def _open(self):
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        client.settimeout(5)
        return client

    def _read_until(self, client, needle, limit=8000, timeout=5):
        buf = b""
        deadline = time.monotonic() + timeout
        needle = needle if isinstance(needle, bytes) else needle.encode()
        while needle.lower() not in buf.lower() and time.monotonic() < deadline:
            try:
                chunk = client.recv(1024)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        self.assertIn(needle.lower(), buf.lower(), buf.decode("utf-8", "replace"))
        return buf

    def _derived(self, user):
        return telnet.accounts()[user]["derived"]

    def _login(self, client, user=None, password=None):
        user = user or telnet._ACCOUNT_NAMES[0]
        self._send_credentials(client, user, password or self._derived(user))
        return self._read_until(client, b"> ")

    def _send_credentials(self, client, user, password):
        """Username then one password attempt; stops at the reply prompt."""
        self._read_until(client, b"login as:")
        client.sendall(user.encode() + b"\r\n")
        self._read_until(client, b"password:")
        client.sendall(password.encode() + b"\r\n")

    def _session(self, client, command):
        """Run one console command and return its output."""
        client.sendall(command.encode() + b"\r\n")
        time.sleep(0.15)
        buf = b""
        while True:
            try:
                chunk = client.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if buf.rstrip().endswith(b">") and len(buf) > 2:
                break
        return buf.decode("utf-8", "replace")

    def test_typing_is_not_echoed_back(self):
        """Echo belongs to the client. A server that mirrors input doubles it."""
        client = self._open()
        greeting = self._read_until(client, b"login as:")
        # The server must not claim to echo: WILL ECHO makes the client mute
        # its own echo, and then every keystroke would have to come back from
        # here to be visible -- which is the doubling this test rules out.
        self.assertNotIn(bytes([telnet.IAC, telnet.WILL, telnet.OPT_ECHO]), greeting)
        self.assertIn("SUN2000", greeting.decode("utf-8", "replace"))
        client.sendall(b"admin\r\n")
        reply = self._read_until(client, b"password:")
        self.assertNotIn(b"admin", reply)
        client.close()

    def test_plant_starts_at_eighty_percent_and_sixty_one_degrees(self):
        client = self._open()
        self._login(client)
        status = self._session(client, "status")
        self.assertIn("80.0%", status)
        self.assertIn("Internal temp: 61 C", status)
        client.close()

    def test_raising_the_cap_makes_the_temperature_climb_every_read(self):
        client = self._open()
        self._login(client)
        self._session(client, "set maxoutput 100")
        readings = []
        for _ in range(3):
            status = self._session(client, "status")
            readings.append(int(status.split("Internal temp:")[1].split("C")[0]))
        client.close()
        self.assertEqual(readings, sorted(readings))
        self.assertGreater(readings[-1], readings[0])
        self.assertLessEqual(readings[-1], telnet.TEMP_LIMIT_C)

    def test_temperature_stays_put_at_or_below_the_base_cap(self):
        client = self._open()
        self._login(client)
        for _ in range(3):
            status = self._session(client, "status")
        self.assertIn("Internal temp: 61 C", status)
        client.close()

    def test_cooking_the_plant_latches_an_overtemperature_fault(self):
        client = self._open()
        self._login(client)
        self._session(client, "set maxoutput 100")
        status = ""
        for _ in range(40):
            status = self._session(client, "status")
            if "overtemperature" in status:
                break
        client.close()
        self.assertIn("0206", status)
        self.assertIn("output derated", status)
        self.assertEqual(telnet.STATE["active_power_w"], 0)
        self.assertEqual(telnet.STATE["internal_temp_c"], telnet.TEMP_LIMIT_C)

    def test_temperature_falls_after_remote_shutdown(self):
        client = self._open()
        self._login(client)
        self._session(client, "set maxoutput 100")
        for _ in range(4):
            self._session(client, "status")
        hot = telnet.STATE["internal_temp_c"]
        self._session(client, "off")
        self._session(client, "status")
        self.assertLess(telnet.STATE["internal_temp_c"], hot)
        client.close()

    def _summary_tiers(self):
        return [f["tier"] for e, f in self.events if e == "telnet_summary"]

    def test_a_port_scanner_is_tier_scan(self):
        """Connect and leave: the commonest botnet behaviour, and not a hack."""
        client = self._open()
        self._read_until(client, b"login as:")
        client.close()
        time.sleep(0.3)
        self.assertEqual(self._summary_tiers()[-1], "scan")

    def test_username_alone_promotes_to_auth(self):
        """The observed bot: types a username, reads Password:, disconnects."""
        client = self._open()
        self._read_until(client, b"login as:")
        client.sendall(b"admin\r\n")
        self._read_until(client, b"password:")
        client.close()
        time.sleep(0.3)
        self.assertEqual(self._summary_tiers()[-1], "auth")

    def test_a_client_stuck_at_the_prompt_is_still_recorded(self):
        """A collector running while the session is open must see the client."""
        client = self._open()
        self._read_until(client, b"login as:")
        tiers = [f["tier"] for e, f in self.events if e == "telnet_client"]
        self.assertEqual(tiers[:1], ["scan"])
        client.close()

    def test_guessing_passwords_without_success_is_tier_auth(self):
        """Failed guesses still count as credential access, not as a scan.

        Supplying a username is itself an admission of intent: the bot that
        types "admin" and drops at the password prompt is trying to log in.
        Only a client that never names an account is a mere scan.
        """
        client = self._open()
        self._read_until(client, b"login as:")
        client.sendall(b"root\r\n")
        for pw in (b"root", b"1234", b"password"):
            self._read_until(client, b"password:")
            client.sendall(pw + b"\r\n")
        self._read_until(client, b"access denied")
        client.close()
        time.sleep(0.3)
        self.assertEqual(self._summary_tiers()[-1], "auth")
        attempts = [f for e, f in self.events if e == "telnet_login"]
        self.assertEqual(len(attempts), 3)
        self.assertTrue(all(f["result"] == "failure" for f in attempts))
        # The guessed passwords are recorded only as a length.
        self.assertEqual([f["password_length"] for f in attempts], [4, 4, 8])

    def test_authenticating_but_only_reading_is_tier_auth(self):
        client = self._open()
        self._login(client)
        self._session(client, "status")
        self._session(client, "help")
        client.sendall(b"exit\r\n")
        time.sleep(0.4)
        self.assertEqual(self._summary_tiers()[-1], "auth")

    def test_issuing_a_control_command_is_tier_control(self):
        client = self._open()
        self._login(client)
        self._session(client, "set maxoutput 40")
        client.sendall(b"exit\r\n")
        time.sleep(0.4)
        summary = [f for e, f in self.events if e == "telnet_summary"][-1]
        self.assertEqual(summary["tier"], "control")
        self.assertEqual(summary["controls"], ["set maxoutput 40"])

    def test_tier_only_ever_rises_across_sessions_from_one_address(self):
        """A scanner that authenticated earlier must not be demoted by a later
        bare connect: the category describes the client, not the socket."""
        client = self._open()
        self._login(client)
        self._session(client, "off")
        client.close()
        time.sleep(0.3)

        again = self._open()
        self._read_until(again, b"login as:")
        again.close()
        time.sleep(0.3)
        self.assertEqual(self._summary_tiers()[-1], "control")

    def test_obvious_password_for_a_known_account_gets_in(self):
        """The bot case: admin/admin, no harvesting, no cleverness."""
        client = self._open()
        self._login(client, user="admin", password="admin")
        self.assertIn("SUN2000", self._session(client, "status"))
        client.close()
        login = [f for e, f in self.events if e == "telnet_login" and f["result"] == "success"][-1]
        self.assertEqual(login["via"], "common")

    def test_derived_password_also_gets_in_and_is_tagged_derived(self):
        client = self._open()
        self._login(client, user="admin", password=self._derived("admin"))
        client.close()
        login = [f for e, f in self.events if e == "telnet_login" and f["result"] == "success"][-1]
        self.assertEqual(login["via"], "derived")

    def test_common_password_is_per_account_not_global(self):
        """admin's obvious password must not open someone else's account."""
        client = self._open()
        self._send_credentials(client, "service", "admin123")
        self._read_until(client, b"password:")
        client.close()
        failed = [f for e, f in self.events if e == "telnet_login"]
        self.assertTrue(all(f["result"] == "failure" for f in failed))

    def test_common_password_lets_a_bot_reach_plant_control(self):
        """The point of the list: a guesser lands in the menu-exploiter tier."""
        client = self._open()
        self._login(client, user="admin", password="admin")
        self._session(client, "off")
        client.sendall(b"exit\r\n")
        time.sleep(0.4)
        summary = [f for e, f in self.events if e == "telnet_summary"][-1]
        self.assertEqual(summary["tier"], "control")

    def test_password_prompt_starts_on_its_own_line(self):
        """`login as: admin` must not run into `Password:` on one row."""
        client = self._open()
        self._read_until(client, b"login as:")
        client.sendall(b"admin\r\n")
        buf = self._read_until(client, b"password:")
        text = buf.decode("utf-8", "replace")
        # The prompt must be preceded by a line break, not tacked onto the echo
        # of the username.
        self.assertIn("\r\nPassword:", text)
        self.assertNotIn("adminPassword:", text.replace("\r\n", ""))
        client.close()

    def test_grid_frequency_is_us_sixty_hertz(self):
        client = self._open()
        self._login(client)
        status = self._session(client, "status")
        self.assertIn("60.01 Hz", status)
        self.assertNotIn("50.0", status)
        client.close()

    def test_plant_reports_a_working_load_not_a_flat_test_value(self):
        client = self._open()
        self._login(client)
        status = self._session(client, "status")
        self.assertIn("3980 W", status)
        # DC strings are delivering power to match, and stay plausible for a
        # 5 kW inverter rather than being copies of the AC figure.
        self.assertIn("DC input 1:   2085 W", status)
        self.assertIn("DC input 2:   2040 W", status)
        client.close()

    def test_throttling_derates_the_dc_strings_with_the_output(self):
        client = self._open()
        self._login(client)
        self._session(client, "set maxoutput 20")
        status = self._session(client, "status")
        self.assertIn("1000 W", status)
        # 1000 W AC: the arrays follow it down (0.53/0.51 split), rather than
        # reporting full sunlight into a throttled inverter.
        self.assertIn("DC input 1:   530 W", status)
        self.assertIn("DC input 2:   510 W", status)
        client.close()

    def test_an_idle_client_does_not_block_other_clients(self):
        """Concurrency regression: one silent socket must not stall the port.

        A synchronous accept loop let a single client that connected and never
        typed hold serve() for the full read timeout, so every other scanner was
        left waiting. A port sweep triggers it by accident.
        """
        idle = self._open()
        self._read_until(idle, b"login as:")
        # Leave it sitting at the prompt, then prove a second client is served.
        other = self._open()
        banner = self._read_until(other, b"login as:", timeout=3)
        self.assertIn("SUN2000", banner.decode("utf-8", "replace"))
        idle.close()
        other.close()

    def test_many_idle_connections_are_capped_not_unbounded(self):
        """A sweep must not spawn unbounded threads."""
        held = []
        try:
            for _ in range(telnet.LISTEN_BACKLOG + 25):
                try:
                    held.append(self._open())
                except OSError:
                    break
            # The listener is still alive and still answering after a flood.
            probe = self._open()
            self.assertIn(b"SUN2000",
                          self._read_until(probe, b"login as:", timeout=5))
            probe.close()
        finally:
            for conn in held:
                try:
                    conn.close()
                except OSError:
                    pass

    def test_connect_and_drop_is_not_reported_as_auth_failure(self):
        """A bare probe never typed anything; calling it an auth failure lies."""
        client = self._open()
        self._read_until(client, b"login as:")
        client.close()
        time.sleep(0.3)
        session = [f for e, f in self.events if e == "telnet_session"]
        self.assertEqual(session[-1]["outcome"], "no_login_attempt")

    def test_username_then_drop_is_reported_as_auth_failure(self):
        client = self._open()
        self._read_until(client, b"login as:")
        client.sendall(b"admin\r\n")
        self._read_until(client, b"password:")
        client.close()
        time.sleep(0.3)
        session = [f for e, f in self.events if e == "telnet_session"]
        self.assertEqual(session[-1]["outcome"], "auth_failed")
        summary = [f for e, f in self.events if e == "telnet_summary"][-1]
        self.assertTrue(summary["username_supplied"])

    def test_banner_identifies_a_solar_controller(self):
        client = self._open()
        text = self._read_until(client, b"login as:")
        client.close()
        self.assertIn("SUN2000", text.decode("utf-8", "replace"))

    def test_credentials_are_logged_without_the_password(self):
        client = self._open()
        admin = telnet._ACCOUNT_NAMES[0]
        self._send_credentials(client, admin, "wrong-password")
        # First login failed, so the prompt loops; the real one then succeeds.
        self._read_until(client, b"password:")
        client.sendall(self._derived(admin).encode() + b"\r\n")
        self._read_until(client, b"> ")
        client.close()

        logins = [f for e, f in self.events if e == "telnet_login"]
        self.assertEqual([f["result"] for f in logins], ["failure", "success"])
        self.assertEqual(logins[0]["password_length"], len("wrong-password"))
        self.assertNotIn("password", logins[0])

    def test_shutting_the_plant_down_is_reported_and_logged(self):
        client = self._open()
        self._login(client)
        self.assertIn("GRID-CONNECTED", self._session(client, "status"))
        self.assertIn("Remote shutdown accepted", self._session(client, "off"))
        self.assertIn("OFF (remote shutdown)", self._session(client, "status"))
        client.close()
        controls = [f for e, f in self.events if e == "telnet_control"]
        self.assertEqual(controls[-1]["action"], "remote_shutdown")
        self.assertFalse(telnet.STATE["grid_connected"])

    def test_turning_output_down_changes_the_next_reading(self):
        client = self._open()
        self._login(client)
        out = self._session(client, "set maxoutput 50")
        self.assertIn("50.0%", out)
        # The point of the decoy: a real Modbus register read reflects the write.
        regs = self._session(client, "regs")
        self.assertIn("40075      1   2500", regs)
        status = self._session(client, "status")
        self.assertIn("2500 W", status)
        client.close()
        control = [f for e, f in self.events if e == "telnet_control"][-1]
        self.assertEqual(control["action"], "set_max_output")
        self.assertEqual(control["resulting_w"], 2500)

    def test_out_of_range_limit_is_refused_and_leaves_state_alone(self):
        client = self._open()
        self._login(client)
        self.assertIn("out of range", self._session(client, "set maxoutput 140"))
        client.close()
        self.assertEqual(telnet.STATE["ac_output_limit_percent"],
                         telnet.PLANT_BASE_LIMIT_PERCENT)

    def test_unknown_commands_do_not_break_the_session(self):
        client = self._open()
        self._login(client)
        self.assertIn("unrecognized command", self._session(client, "wget http://x/y"))
        self.assertIn("SUN2000", self._session(client, "status"))
        client.close()

    def test_negotiation_bytes_are_stripped_not_typed_into_the_username(self):
        client = self._open()
        self._read_until(client, b"login as:")
        # A raw scanner: IAC WILL SGA immediately followed by the username.
        client.sendall(b"\xff\xfb\x03" + telnet._ACCOUNT_NAMES[0].encode() + b"\r\n")
        self._read_until(client, b"password:")
        client.sendall(self._derived("admin").encode() + b"\r\n")
        self._read_until(client, b"> ")
        client.close()
        usernames = [f.get("username") for e, f in self.events if e == "telnet_login_attempt"]
        self.assertEqual(usernames, ["admin"])

    def test_bad_password_three_times_closes_the_connection(self):
        client = self._open()
        self._read_until(client, b"login as:")
        client.sendall(b"admin\r\n")
        for _ in range(3):
            self._read_until(client, b"password:")
            client.sendall(b"nope\r\n")
        text = self._read_until(client, b"access denied")
        self.assertIn(b"Access denied", text)
        client.close()
        self.assertEqual([f for e, f in self.events if e == "telnet_session"][-1]["outcome"],
                         "auth_failed")


if __name__ == "__main__":
    unittest.main()
