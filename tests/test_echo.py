import socket
import threading
import time
import unittest

import echo


class EchoListenerTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.stop = threading.Event()
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", 0))
        self.port = self.tcp.getsockname()[1]
        self.tcp.listen(16)
        self.tcp.setblocking(False)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp.bind(("127.0.0.1", self.port))
        self.udp.setblocking(False)
        self.thread = threading.Thread(
            target=echo.serve,
            args=(self.tcp, self.udp, self._log, self.stop, 0.1),
            daemon=True,
        )
        self.thread.start()

    def tearDown(self):
        self.stop.set()
        self.thread.join(2)
        self.tcp.close()
        self.udp.close()

    def _log(self, event, **fields):
        self.events.append((event, fields))

    def _wait_for_events(self, count):
        deadline = time.monotonic() + 2
        while len(self.events) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertGreaterEqual(len(self.events), count)

    def test_udp_logs_repeats_and_sends_no_reply(self):
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(0.2)
        for _ in range(2):
            client.sendto(b"echo me", ("127.0.0.1", self.port))
            with self.assertRaises(socket.timeout):
                client.recvfrom(1024)
        self._wait_for_events(2)
        client.close()

        self.assertEqual([event for event, _ in self.events[:2]], ["echo_probe"] * 2)
        self.assertEqual([fields["protocol"] for _, fields in self.events[:2]], ["udp"] * 2)
        self.assertEqual([fields["bytes"] for _, fields in self.events[:2]], [7, 7])
        self.assertEqual([fields["repeats"] for _, fields in self.events[:2]], [0, 1])

    def test_tcp_logs_payload_and_closes_without_reply(self):
        client = socket.create_connection(("127.0.0.1", self.port), timeout=1)
        client.sendall(b"hello")
        self.assertEqual(client.recv(1024), b"")
        self._wait_for_events(1)
        client.close()

        event, fields = self.events[0]
        self.assertEqual(event, "echo_probe")
        self.assertEqual(fields["protocol"], "tcp")
        self.assertEqual(fields["bytes"], 5)
        self.assertEqual(fields["repeats"], 0)


if __name__ == "__main__":
    unittest.main()
