"""A SunSpec/Modbus solar-controller console served over telnet.

Scanners that land on TCP/23 are looking for an unauthenticated industrial
device. This one exists so they find one: a Huawei SUN2000-style inverter
management console on a plant the estate would plausibly operate.

It is a decoy in the same sense as the web side, with two differences that
matter for how it is read later:

* It is *interactive*. Credentials are accepted and recorded, and the console
  then behaves consistently -- a write command really does change what the
  device reports, so a session that "turned the inverter down" sees 30% on the
  next read instead of a static page that gives it away.
* Nothing is ever connected to anything. The Modbus/SunSpec path only runs
  between the console and the scanner: no socket is opened to a plant, no
  device is addressed, and no value leaves this process.

Logging is the point, so every credential, command, and rejected attempt is
one JSON line in the same shape the web honeypot already emits (via
scannerbait.log_event, so it reaches syslog -> Loki identically).
"""

import os
import selectors
import socket
import threading
import time

# Telnet option negotiation. The console offers the usual character-at-a-time
# and window-size options a real one does, so clients that probe them get
# answers instead of a dumb-terminal reset.
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA, OPT_NAWS, OPT_TTYPE = 1, 3, 31, 24

# What the console calls itself. A plant name is derived from the same
# SCANNERBAIT_SERVERNAME the web decoys use, so both faces of the honeypot
# look like one organisation rather than two unrelated hosts.
SITE = os.environ.get("SCANNERBAIT_TELNET_SITE", "") or "PLANT-SE-2"

# Credentials. Kept short and plausible, and -- most importantly -- *rotating
# with the same clock as the web decoys*, so a scanner that harvested a
# password from /.env cannot also log in here unless the window has not turned.
#
# The passwords are read from scannerbait at call time rather than captured at
# import: CRED_WINDOW is computed when scannerbait loads, and in the container
# this module is the __main__ script, so scannerbait is a separate import that
# must be consulted live for a long-running process to rotate on schedule.
_ACCOUNT_NAMES = ["admin", "operator", "omadm", "installer", "service"]
_ACCOUNTS = {}
_ACCOUNTS_WINDOW = None

# Obvious passwords, per account. A telnet bot does not harvest credentials and
# then think; it tries a short list of the passwords everyone else uses, and
# gives up after three attempts. With only a derived secret on offer, every one
# of those bots dies at the prompt and the console is never reached -- which is
# the opposite of what this decoy is for.
#
# These are deliberately *fixed* rather than rotating. A password that changes
# each day would make the password-hacker count depend on which day a bot
# happened to retry, and a decoy's value is that the same bot produces the same
# observable result every time. Rotation is what the derived secret is for.
#
# An account may hold both: a common password gets a bot in, the derived one
# lets a scanner that harvested a credential from the web side in. The login
# event records which one worked so the two populations stay separable.
COMMON_PASSWORDS = {
    "admin": ["admin", "admin123", "1234", "password", "Huawei@123"],
    "operator": ["operator", "operator123", "123456"],
    "omadm": ["omadm", "huawei", "1234"],
    "installer": ["installer", "installer123", "1234"],
    "service": ["service", "1234", "123456"],
}


def accounts():
    """Current decoy account table, rebuilt when the credential window turns.

    Returns ``{username: {"derived": <rotating secret>}}``. Common passwords
    live in COMMON_PASSWORDS and are checked alongside.
    """
    global _ACCOUNTS, _ACCOUNTS_WINDOW
    import scannerbait
    window = scannerbait.CRED_WINDOW
    if window != _ACCOUNTS_WINDOW:
        _ACCOUNTS = {name: {"derived": scannerbait.cred("password", f"telnet:pw:{name}")}
                     for name in _ACCOUNT_NAMES}
        _ACCOUNTS_WINDOW = window
    return _ACCOUNTS


def check_password(username, password):
    """Which kind of secret matched, or None.

    Returns "common", "derived", or None. A common password is checked first so
    the ordinary bot is reported as what it is: a guesser that got lucky with a
    well-known string, not a scanner that reused a harvested secret.
    """
    for candidate in COMMON_PASSWORDS.get(username, ()):
        if hmac_compare(password, candidate):
            return "common"
    secret = accounts().get(username, {}).get("derived")
    if secret and hmac_compare(password, secret):
        return "derived"
    return None

# The plant this console manages. Values are held as process state, not
# derived per request, because the whole point is that writes persist for the
# life of the process and are visible to the next reader.
#
# The plant starts where an operator would leave it: capped at 80% with the
# cabinet already hot at 61 C. Raising the cap is the interesting move --
# temperature then climbs and keeps climbing while the cap is above 80%, so a
# scanner that pushes the plant and polls it watches the consequence build.
# Nothing here models heat properly; it models *cause and visible effect*,
# which is what the attacker is looking for.
PLANT_BASE_LIMIT_PERCENT = 80.0
TEMP_BASE_C = 61
TEMP_LIMIT_C = 80       # the thermal limit a real cabinet protects itself at

STATE = {
    "ac_output_limit_percent": PLANT_BASE_LIMIT_PERCENT,
    "ac_max_output_w": 5000,
    # Capped at 80% of a 5 kW nameplate = 4 kW ceiling; the plant is running at
    # its ceiling because the site is working, and the arrays are delivering
    # slightly more DC than that after conversion losses.
    "active_power_w": 3980,
    "reactive_power_var": 0,
    "grid_connected": True,      # inverter is exporting
    "remote_shutdown": False,    # a real Huawei has this latch
    "dc_inputs": [2085, 2040],   # string power in watts, full southern array
    "fault": 0,
    "last_command": None,
    "internal_temp_c": TEMP_BASE_C,
    # A US plant: 60 Hz, with the small wander a synced inverter reports.
    "grid_hz": 60.01,
}

# How much each poll of a stressed plant adds. Small enough that it reads as a
# device warming up, large enough that a scanner watching status sees it move.
TEMP_RISE_C = 0.7


def _thermal_step():
    """Advance the cabinet temperature once per observation.

    Called from every read (the ``status`` command and a register read), because
    the attacker's view of the plant is only what it can observe: a temperature
    that rose while nobody was looking would be invisible to it anyway, and
    tying the rise to observation keeps the behaviour consistent for a scanner
    that reconnects between polls.

    Above the base cap the cabinet heats; at or below it, it sheds heat again.
    The limit is clamped so a runaway scanner parks at a plausible fault
    temperature rather than at an absurd one.
    """
    s = STATE
    if s["remote_shutdown"]:
        floor = TEMP_BASE_C - 12          # no export, cabinet sheds heat
        s["internal_temp_c"] = max(floor, s["internal_temp_c"] - 0.5)
    elif s["ac_output_limit_percent"] > PLANT_BASE_LIMIT_PERCENT:
        # The further over the base cap, the faster it climbs.
        load = (s["ac_output_limit_percent"] - PLANT_BASE_LIMIT_PERCENT) / 20.0
        s["internal_temp_c"] = min(TEMP_LIMIT_C,
                                   s["internal_temp_c"] + TEMP_RISE_C * (1 + load))
    else:
        s["internal_temp_c"] = max(TEMP_BASE_C, s["internal_temp_c"] - 0.5)

    # A cabinet that reaches its thermal limit protects itself the way the real
    # device does: derate to zero and latch a fault. Without this the climb is
    # just an increasing number rather than a consequence.
    if s["internal_temp_c"] >= TEMP_LIMIT_C and not s["remote_shutdown"]:
        if s["fault"] == 0:
            s["fault"] = 0x0206          # overtemperature derating
            s["grid_connected"] = False
            s["active_power_w"] = 0
            s["dc_inputs"] = [0, 0]
            s["last_command"] = "thermal derating (fault 0206)"

BOOT_TIME = int(time.time()) - 63 * 3600  # been up ~2.6 days

# How far a client got, which is the whole point of this decoy: a port scanner,
# a password guesser, and a device that actually issued control commands are
# three different findings and must not be collapsed into "someone hit port 23".
#
#   scan  - connected and left before authenticating (most botnet traffic)
#   auth  - authenticated, then only ever read or did nothing
#   control - authenticated and issued at least one command that changes the plant
#
# The tier is decided per client address, not per session, so a scanner that
# opens fifty sockets and one real console session is remembered as `control`.
SESSIONS = {}
TIER_SCAN, TIER_AUTH, TIER_CONTROL = 1, 2, 3
_TIER_RANK = {"scan": TIER_SCAN, "auth": TIER_AUTH, "control": TIER_CONTROL}


SESSION_CAP = 8192


def _session(ip, log_event):
    """Per-client record, and the first point at which a client is observable.

    A bare TCP connect is recorded immediately as a `scan`, so a client that is
    still sitting at the login prompt when the collector runs is not invisible.
    ``log_event`` is passed in rather than imported at module scope: this file
    runs as ``__main__`` in the container (where scannerbait must be imported
    lazily) and as a plain module under test, and a module-level import would
    make the two cases disagree.
    """
    rec = SESSIONS.get(ip)
    if rec is None:
        rec = SESSIONS[ip] = {
            "tier": "scan",
            "connect_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "authenticated": False,
            "username_supplied": False,
            "usernames": [],
            "auth_failures": 0,
            "commands": [],
            "controls": [],
        }
        log_event("telnet_client", ip=ip, tier="scan", outcome="connect")
        if len(SESSIONS) > SESSION_CAP:
            # Drop the oldest half. This is a decoy under constant scanning;
            # remembering every source forever is a memory-exhaustion path.
            for key in list(SESSIONS)[:SESSION_CAP // 2]:
                if key != ip:
                    del SESSIONS[key]
    return rec


def _promote(rec, ip, tier, log_event, **fields):
    """Raise a client's tier and log the transition once, never the password."""
    previous = rec["tier"]
    if _TIER_RANK[tier] <= _TIER_RANK[previous]:
        return
    rec["tier"] = tier
    log_event("telnet_client", ip=ip, tier=tier, previous_tier=previous, **fields)


# Commands that change the plant. Reads are recorded but never promote a client.
CONTROL_VERBS = {"set", "off", "on", "reboot"}

# Hard limits, used to reject nonsense without ever echoing it back into the
# log unescaped (log_event JSON-encodes; this only bounds the length).
MAX_LINE = 512
# Upper bound on concurrently served telnet sessions. A port sweep can open
# more sockets than threads, and unbounded spawning is its own denial-of-service.
#
# Sized above the listen backlog: if the cap were lower than the backlog, a
# flood would fill the backlog and new connections would be dropped by the
# kernel before the cap could answer them, so a legitimate scanner would be
# refused for reasons that look like the decoy being down.
LISTEN_BACKLOG = 256
MAX_CONNECTIONS = 512


def banner():
    return (
        "\r\n"
        "SUN2000 V200R023C10SPC020\r\n"
        "Huawei Technologies Co., Ltd.\r\n"
        "  (c) 1988-2026 Huawei Device Co., Ltd.\r\n"
        "\r\n"
        "                NOTICE\r\n"
        "  This device is the property of the operator of\r\n"
        f"  {SITE} and is for authorised use only.\r\n"
        "  All activity is recorded.\r\n"
        "\r\n"
    )


def login(sock, ip, send, log_event, password_attempts=3):
    """Prompt for credentials. Returns the account name, or None if refused."""
    send("login as: ")
    username = None
    for _ in range(password_attempts):
        line = _readline(sock)
        if line is None:
            return None
        username = line.strip()
        if not username:
            send("login as: ")
            continue
        break
    if not username:
        return None
    rec = _session(ip, log_event)
    rec["username_supplied"] = True
    if username[:120] not in rec["usernames"] and len(rec["usernames"]) < 8:
        rec["usernames"].append(username[:120])
    log_event("telnet_login_attempt", ip=ip, username=username[:120], stage="username")
    # Supplying a username is already credential guessing: the bot that types
    # "admin" and drops at the password prompt is trying to log in, not merely
    # probing the port. Promote here rather than waiting for a password to be
    # submitted, which most of them never do.
    _promote(rec, ip, "auth", log_event, reason="username_supplied")
    # The client's echo already ended the line; without this the prompt lands on
    # the same row as the typed username ("login as: adminPassword:").
    send("\r\n")
    send("Password: ")

    for attempt in range(password_attempts):
        line = _readline(sock, echo=False)
        if line is None:
            return None
        password = line.rstrip("\r\n")
        matched = check_password(username, password)
        # Record that a credential was offered and whether it worked, never the
        # value itself: the same rule the web form follows, so a honeypot log
        # dump cannot become a password dump.
        if matched:
            rec["authenticated"] = True
            _promote(rec, ip, "auth", log_event, reason="authenticated")
            log_event("telnet_login", ip=ip, username=username[:120], result="success",
                      attempts=attempt + 1, via=matched)
            send("\r\n")
            return username
        rec["auth_failures"] += 1
        log_event("telnet_login", ip=ip, username=username[:120], result="failure",
                  attempts=attempt + 1, password_length=len(password))
        send("\r\n")
        if attempt + 1 < password_attempts:
            send("Password: ")
    send("\r\nAccess denied\r\n")
    return None


def hmac_compare(left, right):
    """Constant-time comparison; the values are decoys, but the habit is cheap."""
    import hmac
    return hmac.compare_digest(left.encode(), right.encode())


def console(sock, user, ip, send, log_event):
    """The authenticated console. Every verb is logged before it acts."""
    send(f"\r\nWelcome to {SITE}\r\n"
         f"Last login: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(BOOT_TIME))} from 10.44.7.12\r\n")
    prompt = f"{user}@{SITE.lower()}> "
    while True:
        send(prompt)
        line = _readline(sock)
        if line is None:
            return
        command = line.strip()
        if not command:
            continue
        rec = _session(ip, log_event)
        if len(rec["commands"]) < 40:
            rec["commands"].append(command[:MAX_LINE])
        verb = command.split()[0].lower()
        if verb in CONTROL_VERBS and len(rec["controls"]) < 20:
            rec["controls"].append(command[:MAX_LINE])
            _promote(rec, ip, "control", log_event, reason="plant_control")
        if not _dispatch(command, send, log_event, user, ip):
            return


def _dispatch(command, send, log_event, user, ip):
    """Run one console verb. Returns False when the session should end."""
    parts = command.split()
    verb = parts[0].lower()
    args = parts[1:]

    if verb in ("exit", "logout", "quit", "bye"):
        send("Connection to " + SITE.lower() + " closed.\r\n")
        return False
    if verb == "help" or verb == "?":
        send(_HELP)
        return True
    if verb == "status" or (verb == "show" and args and args[0] == "status"):
        send(_status())
        return True
    if verb == "set" and len(args) >= 2 and args[0] in ("maxoutput", "limit"):
        _set_limit(args[1], send, log_event, user, ip)
        return True
    if verb == "off" or (verb == "set" and args and args[0] == "output"):
        if verb == "set" and len(args) >= 2 and args[1] not in ("off", "0"):
            _set_limit(args[1], send, log_event, user, ip)
            return True
        _shutdown(send, log_event, user, ip)
        return True
    if verb == "on":
        STATE["remote_shutdown"] = False
        STATE["grid_connected"] = True
        log_event("telnet_control", ip=ip, username=user, action="start", via="console")
        send("Inverter start commanded. Grid synchronisation in progress.\r\n")
        return True
    if verb == "reboot":
        log_event("telnet_control", ip=ip, username=user, action="reboot", via="console")
        send("Rebooting controller...\r\n")
        return False
    if verb in ("regs", "read", "modbus"):
        send(_registers())
        return True
    if verb == "whoami":
        send(f"{user}\r\n")
        return True
    if verb == "users":
        send("admin operator omadm installer service\r\n")
        return True
    if verb in ("history", "log", "logs"):
        send(_event_log())
        return True
    if verb in ("clear", "cls"):
        send("\x1b[H\x1b[2J")
        return True
    send(f"unrecognized command: {verb[:40]}\r\n")
    return True


def _set_limit(raw, send, log_event, user, ip):
    try:
        value = float(raw.rstrip("%"))
    except ValueError:
        send(f"invalid value: {raw[:40]}\r\n")
        return
    if value < 0 or value > 100:
        send("value out of range (0-100)\r\n")
        return
    STATE["ac_output_limit_percent"] = round(value, 1)
    STATE["active_power_w"] = round(STATE["ac_max_output_w"] * value / 100.0)
    # DC tracks AC output at roughly the inverter's efficiency, so a capped
    # plant reports arrays that are derated with it rather than delivering full
    # sun into a throttled inverter.
    kw = STATE["active_power_w"] / 1000.0
    STATE["dc_inputs"] = [int(round(kw * 1000 * 0.53)), int(round(kw * 1000 * 0.51))]
    log_event("telnet_control", ip=ip, username=user,
              action="set_max_output", value_percent=STATE["ac_output_limit_percent"],
              resulting_w=STATE["active_power_w"], via="console")
    send(f"AC output limit set to {STATE['ac_output_limit_percent']:.1f}%\r\n")


def _shutdown(send, log_event, user, ip):
    STATE["remote_shutdown"] = True
    STATE["grid_connected"] = False
    STATE["active_power_w"] = 0
    log_event("telnet_control", ip=ip, username=user, action="remote_shutdown", via="console")
    send("Remote shutdown accepted. Inverter disconnected from grid.\r\n")


def _status():
    _thermal_step()
    s = STATE
    mode = "OFF (remote shutdown)" if s["remote_shutdown"] else (
        "GRID-CONNECTED" if s["grid_connected"] else "STANDBY")
    return (
        f"Plant:        {SITE}\r\n"
        f"Device:       SUN2000-5KTL-L1  SN A7F13C4\r\n"
        f"Firmware:     V2.3.1.7\r\n"
        f"Uptime:       {_uptime()}\r\n"
        f"Mode:         {mode}\r\n"
        f"AC power:     {s['active_power_w']} W\r\n"
        f"Reactive:     {s['reactive_power_var']} var\r\n"
        f"AC limit:     {s['ac_output_limit_percent']:.1f}% of {s['ac_max_output_w']} W\r\n"
        f"DC input 1:   {s['dc_inputs'][0]} W\r\n"
        f"DC input 2:   {s['dc_inputs'][1]} W\r\n"
        f"Grid freq:    {s['grid_hz']:.2f} Hz\r\n"
        f"Internal temp: {s['internal_temp_c']:.0f} C\r\n"
        f"Fault code:   {s['fault']:04X}" + (
            "  (overtemperature, output derated)\r\n" if s["fault"] == 0x0206 else "\r\n")
    )


def _registers():
    _thermal_step()
    s = STATE
    # Addresses and scaling follow the SunSpec Model 101 layout a SUN2000
    # reports, so a scanner that knows the spec sees consistent numbers: W
    # (40075) and its scale factor -1 (40084) multiply out to the same watts
    # the status page prints.
    return (
        "start  count  value\r\n"
        f"40070      2  {1:5d} {66:5d}\r\n"
        f"40075      1  {s['active_power_w']:5d}\r\n"
        f"40077      1  {int(s['active_power_w'] * 0.01) if s['active_power_w'] else 0:5d}\r\n"
        f"40084      1  {-1:5d}\r\n"
    )


def _event_log():
    entries = [
        "2026-12-08 02:14:51 INFO  grid connect ok, freq 60.01 Hz",
        "2026-12-08 02:14:52 INFO  MPPT scan complete, DC1 1810 W DC2 1785 W",
        "2026-12-09 16:40:03 WARN  grid voltage dip 214.6 V, ride-through",
        "2026-12-10 03:02:11 INFO  scheduled firmware check, no update",
    ]
    if STATE["last_command"]:
        entries.append("2026-12-10 11:00:00 INFO  remote command: " + STATE["last_command"])
    return "\r\n".join(entries) + "\r\n"


def _uptime():
    seconds = int(time.time()) - BOOT_TIME
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    return f"{days} days, {hours} hours, {rem // 60} minutes"


_HELP = (
    "Commands:\r\n"
    "  status                 show plant and device state\r\n"
    "  set maxoutput <0-100>  cap AC export at a percentage of nameplate\r\n"
    "  off                    remote shutdown (disconnect from grid)\r\n"
    "  on                     clear remote shutdown\r\n"
    "  reboot                 restart controller\r\n"
    "  regs                   read SunSpec holding registers\r\n"
    "  users                  list local accounts\r\n"
    "  log                    recent controller events\r\n"
    "  exit                   close session\r\n"
)


def _readline(sock, echo=True, timeout=120.0):
    """Read one telnet line from the client socket.

    Echo is negotiated *off* and the server never mirrors input. A client that
    honours ``WILL ECHO`` turns off its own local echo, so a server that also
    echoes every keystroke shows the operator's typing twice; one that answers
    ``WONT ECHO`` and still echoes leaves the client showing nothing. Letting
    the client own echo is the only arrangement that is correct for both real
    telnet clients and raw sockets. ``echo`` is kept so callers read clearly
    (a password is never echoed regardless).
    """
    buf = b""
    while True:
        sock.settimeout(timeout)
        try:
            chunk = sock.recv(1024)
        except (socket.timeout, OSError):
            return None
        if not chunk:
            return None
        cleaned, replies = strip_negotiation(chunk, echo)
        if replies:
            sock.sendall(replies)
        for byte in cleaned:
            if byte in (13, 10):
                buf += b"\n"
                return buf.decode("utf-8", "replace")
            if byte in (8, 127):
                if buf:
                    buf = buf[:-1]
                continue
            if byte == 3:  # Ctrl-C
                sock.sendall(b"\r\n")
                return b"\n"
            if len(buf) < MAX_LINE:
                buf += bytes([byte])


def strip_negotiation(data, echo):
    """Remove telnet commands from ``data``, returning (payload, replies).

    A scanner that opens a raw socket often sends stray 0xFF bytes, so an
    unterminated IAC is dropped rather than treated as text.
    """
    out = bytearray()
    replies = bytearray()
    index = 0
    while index < len(data):
        byte = data[index]
        if byte != IAC:
            out.append(byte)
            index += 1
            continue
        if index + 1 >= len(data):
            break
        command = data[index + 1]
        if command == IAC:
            out.append(IAC)
            index += 2
            continue
        if command in (DO, DONT, WILL, WONT):
            if index + 2 >= len(data):
                break
            option = data[index + 2]
            if command == DO and option in (OPT_SGA, OPT_NAWS, OPT_TTYPE):
                replies += bytes([IAC, WILL, option])
            elif command == DO and option == OPT_ECHO:
                # A client asking us to echo is asking for the doubling this
                # server deliberately avoids; refuse rather than comply.
                replies += bytes([IAC, WONT, OPT_ECHO])
            elif command == WILL and option in (OPT_ECHO, OPT_SGA):
                replies += bytes([IAC, DO, option])
            else:
                replies += bytes([IAC, WONT if command == DO else DONT, option])
            index += 3
            continue
        if command == SB:
            end = data.find(bytes([IAC, SE]), index + 2)
            if end == -1:
                break
            index = end + 2
            continue
        index += 2
    return bytes(out), bytes(replies)

def handle(sock, peer, log_event):
    """Serve one telnet session from accept to close."""
    ip = peer[0]
    try:
        # WONT ECHO, not WILL: the client keeps its own echo so typing appears
        # exactly once. SGA on both sides means no line buffering surprises.
        sock.sendall(bytes([IAC, WONT, OPT_ECHO, IAC, WILL, OPT_SGA,
                            IAC, DO, OPT_SGA, IAC, DO, OPT_NAWS,
                            IAC, DO, OPT_TTYPE]))
        sock.sendall(banner().encode())

        def send(text):
            sock.sendall(text.encode("utf-8", "replace"))

        user = login(sock, ip, send, log_event)
        if user is None:
            # Distinguish "tried and failed" from "never tried". A client that
            # connects and drops before the prompt is a bare probe; calling that
            # an auth failure overstates it and made the log unreadable.
            rec = SESSIONS.get(ip) or {}
            outcome = ("auth_failed" if rec.get("username_supplied")
                       else "no_login_attempt")
            log_event("telnet_session", ip=ip, outcome=outcome)
            return
        console(sock, user, ip, send, log_event)
        log_event("telnet_session", ip=ip, username=user, outcome="closed")
    except OSError:
        log_event("telnet_session", ip=ip, outcome="disconnected")
    finally:
        # One terminal record per connection. The collector reads these rather
        # than reconstructing a client's history from the transition events,
        # which keeps the "did they get in, and did they touch the plant"
        # decision in the component that actually observed it.
        rec = SESSIONS.get(ip)
        if rec is not None:
            log_event("telnet_summary", ip=ip, tier=rec["tier"],
                      authenticated=rec["authenticated"],
                      username_supplied=rec["username_supplied"],
                      usernames=rec["usernames"][:8],
                      auth_failures=rec["auth_failures"],
                      command_count=len(rec["commands"]),
                      controls=rec["controls"][:10],
                      first_seen=rec["connect_at"])
        try:
            sock.close()
        except OSError:
            pass


def _serve_one(conn, peer, log_event):
    """Handle one accepted connection on its own thread."""
    conn.settimeout(120)
    log_event("telnet_connect", ip=peer[0], src_port=peer[1])
    _session(peer[0], log_event)
    try:
        handle(conn, peer, log_event)
    except Exception as error:  # one bad session must not stop the listener
        log_event("telnet_session", ip=peer[0], outcome="error",
                  reason=type(error).__name__)


def serve(sock, log_event, stop_event=None):
    """Accept loop. ``sock`` is a listening TCP socket, set non-blocking.

    Each connection is served on its own thread. A synchronous loop is a
    denial-of-service in one line: a single client that connects and never
    types holds the accept loop inside handle() until the 120 s read timeout,
    during which every other scanner is left in the backlog. A port sweep does
    that by accident, and the honeypot sees nothing while it happens.

    Threads are daemonized and bounded: a scanner that opens thousands of idle
    sockets must not spawn unbounded threads, so the live count is capped and
    excess connections are closed immediately (still logged, so the attempt is
    visible).
    """
    live = set()
    lock = threading.Lock()

    def reap():
        with lock:
            live.discard(threading.current_thread())

    try:
        while stop_event is None or not stop_event.is_set():
            try:
                conn, peer = sock.accept()
            except socket.timeout:
                continue
            except (BlockingIOError, InterruptedError):
                time.sleep(0.05)
                continue
            except OSError:
                continue
            with lock:
                if len(live) >= MAX_CONNECTIONS:
                    conn.close()
                    log_event("telnet_session", ip=peer[0], outcome="busy")
                    continue
                worker = threading.Thread(
                    target=lambda c=conn, p=peer: (_serve_one(c, p, log_event), reap()),
                    daemon=True)
                live.add(worker)
            worker.start()
    finally:
        with lock:
            for worker in list(live):
                worker.join(1)


def create_listener(port, host="0.0.0.0"):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(LISTEN_BACKLOG)
    # Blocking accept with a short timeout: the accept loop is its own thread
    # now, so it may block, and a timeout keeps the stop_event check responsive
    # without the busy-spin a non-blocking socket would need.
    listener.settimeout(0.5)
    return listener


if __name__ == "__main__":
    from scannerbait import log_event

    listener = create_listener(int(os.environ.get("SCANNERBAIT_TELNET_PORT", "23")))
    try:
        serve(listener, log_event)
    finally:
        listener.close()
