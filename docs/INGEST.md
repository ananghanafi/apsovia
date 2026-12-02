# Connecting real log sources to APSOVIA

For whoever connects the office devices. APSOVIA receives logs in three ways:

| Way | For | Listens on | Sender proves itself by |
|---|---|---|---|
| **Syslog** (`manage.py run_syslog`) | Firewalls, switches, network devices | UDP and TCP 5514 | Its IP address, registered with the source |
| **HTTP** (`POST /api/ingest/`) | Agents: Fluent Bit, NXLog, Wazuh, scripts | The console's HTTPS address | A token per source (`Authorization: Bearer apsv_...`) |
| **File** (`manage.py ingest_file`) | Sample logs, back-filling an export | — | Run on the server |

Every log stored this way is marked **ingested** (real data). Critical incidents built from ingested logs send the
Critical email to `NOTIFY_CRITICAL_EMAILS`, so tell the recipients before the first test with real logs.

## Formats understood

| Parser (`--parser`) | Devices | Mapped to detection events |
|---|---|---|
| `fortigate` | FortiGate (default syslog format, key=value) | traffic deny/allow, anomaly port scan, IPS, WAF (SQLi, XSS, ...), antivirus, SSL-VPN/admin login fail/success |
| `cef` | Palo Alto, Check Point, Imperva, Trend Micro, and any device that can send CEF | deny/allow, SQLi, web attacks, port scan, malware, login fail/success, exploits |
| `windows` | Windows Security log in JSON (Winlogbeat, NXLog, Wazuh) | 4625/4771/4776 failed logon, 4624 logon (interactive/network/RDP), 1102 log cleared, 4719 audit policy changed, 4728/4732/4756 added to a privileged group |
| `wazuh` | Wazuh `alerts.json` | authentication failed/success, SQL injection, web attacks, rootcheck/malware, scans, Windows events inside Wazuh alerts |
| `json` | Your own scripts | Send APSOVIA's fields directly: `{"ev":"login_failed","ip":"...","user":"...","t":"ISO time"}` |
| `auto` | Mixed or unsure | Tries each parser |

Anything read correctly but not used by a detection rule is stored as a plain log (searchable, never alerted on).
Lines that cannot be read are counted as *failed* and shown on the SIEM page with the last error.

Country: taken from the log when the device provides it (FortiGate `srccountry`). Internal addresses (10/8, 172.16/12,
192.168/16, 100.64/10) count as internal. Other addresses show as unknown (`XX`) until a GeoIP database is connected,
and an unknown country is never treated as "impossible travel".

## 1. Register the source

```
manage.py ingest_source add fw-hq   --parser fortigate --ip 10.0.0.1    # syslog: the firewall's IP
manage.py ingest_source add dc-logs --parser windows                     # HTTP: prints the token once
manage.py ingest_source list
manage.py ingest_source token dc-logs                                    # replace a lost or leaked token
```
The token is shown only once and stored only as a hash. Put it in the sender's configuration and nowhere else.

## 2. Point the device at APSOVIA

**FortiGate** (CLI):
```
config log syslogd setting
    set status enable
    set server "<apsovia server IP>"
    set port 5514
    set mode udp            # or reliable (TCP)
    set format default
end
```

**Palo Alto**: Device → Server Profiles → Syslog → add the APSOVIA server, port 5514, format *BSD*, with a custom
CEF log format for Traffic and Threat logs. Attach the profile in Objects → Log Forwarding and use it in the security rules.

**Windows / Wazuh via Fluent Bit** (`fluent-bit.conf`, sends JSON over HTTPS):
```
[OUTPUT]
    Name          http
    Match         *
    Host          soc.example.co.id
    Port          443
    URI           /api/ingest/
    Format        json_lines
    Header        Authorization Bearer apsv_...
    tls           On
```
For Windows, read the Security channel with Fluent Bit's `winevtlog` input (or Winlogbeat/NXLog into Fluent Bit);
for Wazuh, tail `/var/ossec/logs/alerts/alerts.json`.

## 3. Test with the device's own logs before relying on it

1. Export or capture a few hundred lines from the device, including a failed login and a blocked connection.
2. `manage.py ingest_file <export> --source <name>` on a **test database**, or send them from the device.
3. On the SIEM page, the source must show *Receiving*, **Read close to 100%** and few failures. Check the last error
   for lines that were not understood; new firmware sometimes renames fields.
4. Trigger a harmless test from inside the office (for example six wrong passwords on a test account) and confirm
   the alert appears with the right user and IP.

## Sample logs and a replay without devices

`docs/samples/` holds sample lines written to each vendor's published format (FortiGate, Windows, Palo Alto/Check Point
CEF, Wazuh, and deliberately broken lines). They use documentation IP ranges and invented user names. Times are
templates (`{ISO:-30}` = 30 seconds ago), so a replay looks like an attack happening now:
```
python scripts/replay_samples.py docs/samples/fortigate.log --syslog 127.0.0.1:5514
python scripts/replay_samples.py docs/samples/windows_security.ndjson --url http://127.0.0.1:8080/api/ingest/ --token apsv_...
```
Replayed lines are treated as real logs (Critical emails included), so replay against a test database or with the
email recipients emptied.

## Production

* Run `manage.py run_syslog` as a service next to `apsovia-engine` (same user, same sandbox). Port 514 needs root:
  forward 514 → 5514 in the firewall instead.
* Allow UDP/TCP 5514 only from the registered devices.
* HTTP senders use the console's HTTPS address. A token only allows sending logs; it opens nothing else.
* Request limits: 1 MB and 5,000 records per HTTP request; agents batch below that.
