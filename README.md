# Scannerbait

A small multi-protocol honeypot. Its web scanner decoy listens on port 80 in
the container (port 8099 by default with Compose) and a SunSpec
solar-controller console answers on TCP/23, while separate receive-only
services record mDNS queries on UDP/5353 and Echo Protocol probes on TCP/UDP 7.
The port 7 listener never echoes data, so it cannot be used for reflection.

## What it answers

It recognizes probes seen in the attached session sample, including `/robots.txt`, `.env` variants, AWS/GCP/Azure credential paths, `.git/config`, SSH key paths, `/etc/passwd`, Terraform and Compose files, and VPN profiles such as Zscaler, Tailscale, ZeroTier, Xray, WireGuard, and OpenVPN. Recognized paths return fabricated data; unknown paths get a 404. The server never reads requested paths from disk.

Every fake credential is marked `DECOY_ONLY`, uses the reserved `.invalid` domain or documentation-only IP ranges, and is not usable. Login attempts are recorded without saving passwords. Logs are JSON lines on stdout, with control characters escaped so a request cannot inject terminal controls or extra log records. This also works with the Compose container's read-only root filesystem.

## Telnet: the solar controller

Scanners that poke TCP/23 are looking for an unauthenticated industrial
device. They find a Huawei SUN2000-style inverter console for `PLANT-SE-2`:

```
SUN2000 V200R023C10SPC020
login as: admin
Password:
admin@plant-se-2> status
Mode:         GRID-CONNECTED
AC power:     3980 W
AC limit:     80.0% of 5000 W
DC input 1:   2085 W
Grid freq:    60.01 Hz
Internal temp: 61 C
```

The console invites the two things an attacker wants from a plant:

| command | effect |
| --- | --- |
| `set maxoutput <0-100>` | moves the export cap; the next `status`/`regs` shows the new watts, and the DC strings derate with it |
| `off` / `set output off` | remote shutdown; the inverter reports `OFF (remote shutdown)` until `on` |

The plant starts capped at 80% with the cabinet at 61 C. **Raising the cap
makes it run hot:** every `status` or `regs` above 80% adds about 0.7-2.2 C
(proportionally to how far over the cap it is), climbing toward the 80 C
thermal limit and staying there. At or below 80% it holds 61 C; after a remote
shutdown it cools. At the limit it derates to zero and latches fault `0206`
(overtemperature), so the climb ends in a consequence an operator would act on
rather than a large number. An attacker who pushes the plant and then watches
it sees that build over successive polls.

State is process-wide, so a scanner that throttles the plant, disconnects, and
reconnects still sees it throttled — the consistency check that would call a
decoy out. Writes are recorded (`telnet_control`, with `action`,
`value_percent`, `resulting_w`) and the account, not the password, appears on
every command line.

**Accounts:** `admin`, `operator`, `omadm`, `installer`, `service`. Each
accepts two kinds of secret:

- an **obvious password** (`admin`/`admin`, `operator`/`123456`,
  `installer`/`1234`, …) so a botnet's short guess list gets it onto the
  console instead of dying at the prompt. Fixed, not rotating: a decoy's worth
  is that the same bot produces the same result every time, and a daily
  rotation would make the password-hacker count depend on retry timing.
- a **derived password** from the same `SCANNERBAIT_CRED_SEED` and rotation
  window as the web decoys, so a credential harvested from `/.env` is one the
  console accepts.

The login event records which one worked (`via: "common"` or `"derived"`), so
ordinary guessing and cross-protocol credential reuse stay separable in the
feed. Common passwords are per account: `admin`'s obvious password does not
open `service`.

**Nothing here is industrial.** `regs` renders SunSpec/Modbus register values
as text for the scanner; no socket to a plant is opened, no register write
leaves the process, and no device address is used. `tests/test_telnet.py`
asserts the reported registers follow a write.

Telnet negotiation (`WONT ECHO`, `WILL SGA`, `DO SGA NAWS TTYPE`) is handled
and stripped before the login prompt, so real `telnet` clients and raw socket
scanners both get a usable session, and IAC bytes never reach a logged
username. Echo is deliberately negotiated **off** and input is never mirrored
by the server: claiming `WILL ECHO` would make the client mute its own echo
while the server also echoed, which is the classic doubled-typing defect.

## Run

```sh
docker compose up -d --build
docker compose logs -f scannerbait
docker compose logs -f mdns echo telnet
```

## Terminal-control decoy

`/decoy/terminal.txt` returns sample log lines with commas and quotes plus real BEL/ANSI bytes by default. The 80 BEL bytes may ring a bell, and `ESC[30;40m` makes enclosed text black on black until `ESC[0m` resets it. This is intentionally aimed at testing how scanners and loggers handle terminal controls.

To disable raw controls and return the visible strings `\x07` and `\x1b...` instead, set `SCANNERBAIT_RAW_CONTROLS=0` and recreate the container:

```sh
SCANNERBAIT_RAW_CONTROLS=0 docker compose up -d --force-recreate
```

The controls are confined to this route's response body. They are never placed in HTTP headers or Scannerbait's own logs.

## Configure

- `PORT`: listener port inside the container; default `80`.
- `SCANNERBAIT_CRED_ROTATE_SECONDS`: how long a decoy credential stays
  stable, default `86400` (24 hours). Values are never stored: they are derived
  from `SCANNERBAIT_CRED_SEED` plus the current window, so a credential is
  identical for every probe inside a window and changes at the boundary. Set to
  `0` to disable rotation and get one fixed set per seed.
- `SCANNERBAIT_CRED_SEED`: the secret the decoys are derived from. Change it to
  re-key every decoy credential immediately; leave it unset for the default.
- `SCANNERBAIT_RAW_CONTROLS`: `1` by default; set to `0` to return escaped visible text from the dedicated decoy route.
- `SCANNERBAIT_TELNET_SITE`: plant name shown in the console banner and prompt, default `PLANT-SE-2`.
- `SCANNERBAIT_TELNET_PORT`: console port, default `23`.
