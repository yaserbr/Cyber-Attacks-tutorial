# Classroom MITM / Plaintext HTTP Demo

**Use only on a private network you own (e.g. your own home WiFi) with the
explicit consent of everyone involved, and only against a "victim" machine
you or a willing participant control. Use dummy credentials only
(`student_demo` / `demo1234`). Do not run this against networks, hotspots,
or devices you do not have permission to test.**

This demo has two parts:

- **`server.js`** — a plain HTTP (not HTTPS) login page, listening on
  `0.0.0.0:3000` so it's reachable from other devices on the LAN.
- **`sniff.py`** — an ARP-spoofing "attacker" script that redirects the
  victim machine's traffic through the attacker machine and tries to read
  the login POST in plaintext.

Together they show *why* plaintext HTTP over WiFi is dangerous, and how a
VPN protects you even when someone is actively attacking your local network.

## Setup

**Server machine (victim) and attacker machine must be on the same WiFi
network**, and it must be a network you're authorized to test on.

### Server (victim) machine — Node.js

```
npm install
node server.js
```

It prints both a `localhost` URL and a LAN URL like
`http://192.168.1.42:3000/login` — share the LAN IP with whoever is running
`sniff.py`.

### Attacker machine — Python

```
pip install scapy
```

You also need [Npcap](https://npcap.com/) installed with **"WinPcap
API-compatible Mode"** checked during installation — this lets Scapy send
raw packets on Windows.

`sniff.py` performs ARP spoofing and raw packet capture, so it must be run
in a terminal **with Administrator privileges**.

List the victim LAN IPs (printed by `server.js` on each victim machine)
in a plain text file, one per line — see [`victims.txt`](victims.txt) for
an example with comments explaining the format. Then find your router's
gateway IP (`ipconfig` → "Default Gateway" on any victim machine, or check
your router admin page), and run:

```
python sniff.py --victims-file victims.txt 192.168.1.1
```

`sniff.py` reads every IP in the file, resolves each one's MAC address
(skipping and warning about any that are offline instead of stopping),
and spoofs/monitors all of them simultaneously from this one terminal.
Every captured line is prefixed with the victim IP it came from, e.g.
`[192.168.1.22] CAPTURED PLAINTEXT LOGIN username=... password=...`, so
multiple victims' traffic stays distinguishable in the same output.

The script auto-selects a physical WiFi adapter on the same /24 subnet as
the gateway, explicitly skipping virtual adapters (VirtualBox/VMware, VPN,
Bluetooth, loopback). It prints the selected interface's name,
description, and IP address before sending any ARP traffic — check that
output matches your real WiFi adapter. If it ever picks the wrong one
(e.g. a VirtualBox host-only adapter), override it with `--iface`, which
matches either the friendly name or the driver description:

```
python sniff.py --victims-file victims.txt 192.168.1.1 --iface "Wi-Fi"
python sniff.py --victims-file victims.txt 192.168.1.1 --iface "Intel(R) Wi-Fi 6 AX201 160MHz"
```

**Before running it live, preview the logic with `--dry-run`** — it prints
the full per-victim ARP spoof/restore plan (source/dest IP and MAC, in
both directions, for every victim in the file) without sending any
packets, touching ARP tables, or changing IP forwarding, and without
needing Administrator privileges:

```
python sniff.py --victims-file victims.txt 192.168.1.1 --dry-run
```

The script will:
1. Read the victims file and resolve every victim's and the gateway's MAC
   addresses, printing a summary table (IP → MAC, or "OFFLINE - skipped").
2. Enable IP forwarding on your WiFi adapter (so victims' internet keeps
   working while traffic is being routed through you).
3. Start one spoofing thread per resolved victim, all continuously sending
   spoofed ARP replies so each victim's traffic passes through your
   machine.
4. Sniff traffic to/from any resolved victim on port 3000 and try to parse
   it as HTTP, prefixing each printed line with the victim IP it came
   from.

Press **Ctrl+C** to stop. On exit it automatically restores the correct
ARP mappings for every victim it spoofed (logging each restoration's
success or failure individually) and disables IP forwarding, so victims'
connections are left working normally. If anything looks off afterward,
have that victim machine run `arp -d *` (as Administrator) to flush its
ARP cache, or just reconnect to WiFi.

## Comparing With and Without VPN

### Round 1 — VPN off

1. On the server machine, run `node server.js` and note the LAN IP it
   prints.
2. On the attacker machine, add that IP to `victims.txt`, then run:
   ```
   python sniff.py --victims-file victims.txt <gateway_ip>
   ```
3. On the victim machine, open `http://<victim_lan_ip>:3000/login` and
   submit the form with `student_demo` / `demo1234`.
   - You'll likely see a `plaintext HTTP: GET /login HTTP/1.1` line first,
     from loading the page itself — that's expected, the credentials
     capture line comes right after, from the form submission.
4. Look at the attacker's terminal — it should print:
   ```
   [...] CAPTURED PLAINTEXT LOGIN username=student_demo password=demo1234
   ```
   The ARP spoofing routed the victim's packets through the attacker, and
   because the traffic was plain HTTP, the attacker could read the
   username and password directly.

### Round 2 — VPN on

1. Keep `sniff.py` running from Round 1 (or restart it with the same
   arguments).
2. On the victim machine, connect to any VPN client.
3. Submit the login form again with the same credentials.
4. This time the attacker's terminal shows either:
   - `non-HTTP or encrypted data (...): <hex bytes>` — traffic is still
     arriving on port 3000, but it's now an encrypted blob instead of
     readable HTTP, **or**
   - Nothing at all for that request.

**Why:** ARP spoofing only controls *where the packets are routed on the
local network* — it doesn't decrypt anything. The VPN encrypts the traffic
**before it ever leaves the victim's network card**, so even though the
attacker's machine still physically receives the packets (thanks to ARP
spoofing), all it sees is ciphertext, not the original HTTP request.

**Note for the class:** if the VPN is a "full tunnel" VPN, `sniff.py` may
capture *nothing at all* for the second round — not even encrypted bytes
on port 3000. That's expected, not a bug: a full-tunnel VPN reroutes **all**
of the victim's traffic through its own virtual network interface, so it
never goes out over the WiFi adapter to port 3000 the normal way in the
first place. Either outcome (encrypted blob, or no traffic at all) makes
the same point: the VPN removed the attacker's ability to read the login
credentials, even with an active on-path position via ARP spoofing.

## Known limitations

- `sniff.py` inspects each TCP segment independently (no stream
  reassembly). For this demo's small login form, the POST body always
  fits in a single segment in practice, but a very large request split
  across multiple packets could be mislabeled as "non-HTTP or encrypted
  data" instead of being reassembled and parsed.
- Cleanup (ARP restore + disabling IP forwarding) runs on Ctrl+C. Closing
  the terminal window instead (e.g. clicking the X) can bypass Python's
  exception handling on Windows and skip cleanup — always stop the script
  with Ctrl+C.
