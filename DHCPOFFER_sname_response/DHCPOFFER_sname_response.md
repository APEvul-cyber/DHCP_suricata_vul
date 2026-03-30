# Suricata: DHCP Option 52 (Overload) Detection Gap — Hidden Option Injection via sname/file Fields

## 1. Summary

DHCP Option 52 (Option Overload, RFC 2131 §4.1) instructs clients to parse the BOOTP `sname` (64 bytes) and/or `file` (128 bytes) header fields as additional DHCP option areas. An attacker can use this mechanism to deliver critical network configuration (DNS server, default gateway, domain name) in the `sname`/`file` fields while the standard DHCP options area remains benign-looking.

Suricata's DHCP application-layer parser and associated detection keywords (`dhcp.type`, `dhcp.opcode`, etc.) focus on the standard options area. When Option 52 is present and options are encoded in `sname`/`file`, those options are not covered by existing detection logic. This creates a blind spot where an attacker can perform DNS hijacking, gateway hijacking, and domain spoofing via DHCP without triggering alerts.

This has been verified: BusyBox udhcpc 1.36.1 fully parses and applies options from overloaded sname, writing attacker-controlled DNS, router, and domain to system configuration.

## 2. The Detection Gap

### 2.1 Normal DHCPACK (detected by Suricata)

```
Standard Options Area:
  Option 53 = ACK
  Option 6  = DNS Server (inspectable via dhcp keywords / content match)
  Option 3  = Router (inspectable)
  Option 15 = Domain Name (inspectable)

sname field: "tftp-server" (normal hostname, not parsed as options)
```

### 2.2 Option Overload DHCPACK (not detected by Suricata)

```
Standard Options Area:
  Option 53 = ACK
  Option 54 = Server ID
  Option 51 = Lease Time
  Option 1  = Subnet Mask
  Option 52 = 2 (sname contains options)
  ← No DNS, no router, no domain here

sname field (parsed as options by client):
  Option 6  = Attacker DNS        ← hidden from Suricata
  Option 3  = Attacker Router     ← hidden from Suricata
  Option 15 = evil.corp           ← hidden from Suricata
  Option 255 = End
```

The standard options area appears incomplete but not malicious. The actual malicious configuration is in `sname`, which Suricata's DHCP parser does not currently treat as an options area even when Option 52 signals it should be.

## 3. Verified Attack Results

### Test Environment

- Rogue DHCP server: Scapy (Python 3), crafted DHCPACK with Option 52 = 2
- Victim: BusyBox udhcpc 1.36.1 (Alpine 3.19)
- Network: Docker bridge 10.100.0.0/24

### Client Applied Configuration

```
[udhcpc-script]   Router:  10.100.0.2       ← from overloaded sname
[udhcpc-script]   DNS:     10.100.0.2       ← from overloaded sname
[udhcpc-script]   Domain:  evil.corp        ← from overloaded sname

$ cat /etc/resolv.conf
search evil.corp
nameserver 10.100.0.2
```

## 4. Impact

An attacker can perform:
- DNS hijacking (all name resolution routed to attacker)
- Gateway hijacking (all traffic intercepted via MitM)
- Domain suffix spoofing (short hostname phishing)

All delivered through a mechanism invisible to current Suricata DHCP detection.

## 5. Proposed Detection Rules

### Rule 1: Alert on any DHCPACK/DHCPOFFER containing Option 52

Option 52 is extremely rare in legitimate modern DHCP deployments. Its presence should be treated as suspicious.

```yaml
# Suricata rule: detect Option 52 in DHCP server responses
# Uses Suricata's DHCP app-layer parser + content matching
alert dhcp any any -> any any (
    msg:"DHCP Option Overload (Option 52) detected in server response";
    dhcp.type:2;
    content:"|34 01|";
    classtype:policy-violation;
    sid:1000001; rev:1;
)
```

### Rule 2: Content-based detection on raw UDP

For environments where Suricata's DHCP app-layer parser may not expose sufficient option-level matching:

```yaml
# Suricata rule: raw content match for Option 52 in DHCP responses
alert udp any 67 -> any 68 (
    msg:"DHCP Option Overload (Option 52) in server response - possible hidden option injection";
    content:"|63 82 53 63|"; offset:236; depth:4;
    content:"|34 01|"; distance:0;
    classtype:policy-violation;
    sid:1000002; rev:1;
)
```

### Rule 3: High-confidence evasion indicator

Detect DHCPACK with Option 52 present but critical options (DNS, router) absent from the standard area:

```yaml
alert udp any 67 -> any 68 (
    msg:"DHCP Overload evasion: Option 52 present, DNS absent from standard options";
    content:"|63 82 53 63|"; offset:236; depth:4;
    content:"|34 01|"; distance:0;
    content:!"|06 04|"; distance:0;
    classtype:attempted-admin;
    sid:1000003; rev:1;
)
```

### Longer-Term Recommendation: DHCP Parser Enhancement

Suricata's DHCP application-layer parser (`rust/src/dhcp/`) should be extended to:
1. Detect Option 52 in parsed responses
2. When Option 52 is present, parse `sname` and/or `file` fields as additional options areas (per RFC 2131 §4.1)
3. Expose extracted options to the detection engine via existing DHCP keywords
4. Generate an event when Option 52 is encountered, given its rarity

This would allow existing DHCP detection rules to automatically cover options hidden in overloaded fields.

### EVE JSON Logging Enhancement

Suricata's EVE JSON DHCP logger should include:
- An `overload` field when Option 52 is present
- Options extracted from `sname`/`file` when overloaded
- This enables SIEM-level detection and forensic analysis

## 6. Reproduction

### Steps

```bash
docker compose up -d

docker cp DHCPOFFER_sname_response/rogue_sname_server.py \
    rogue-dhcp-server:/poc/

# Start Suricata monitoring on the test network interface

# Launch rogue server with Option Overload
docker exec rogue-dhcp-server bash -c \
    'cd /poc && python3 rogue_sname_server.py 20 10.100.0.2 B' &
sleep 3

# Trigger DHCP on victim
docker exec client-udhcpc sh -c \
    'ip addr flush dev eth0 && udhcpc -i eth0 -f -v -S -O search -n -q'

# Verify: client applied attacker config
docker exec client-udhcpc cat /etc/resolv.conf

# Check Suricata: no DHCP alert should have fired (without proposed rules)
```

### Files

| File | Description |
|------|-------------|
| `rogue_sname_server.py` | Scapy-based rogue server generating Option Overload DHCPACK |
| `run_poc.sh` | Orchestration script |
| `logs/sname_caseB.pcap` | Packet capture of Option Overload attack (can be replayed through Suricata) |
| `logs/dhcp_caseB.log` | Client output showing applied attacker config |

The pcap file can be used directly with `suricata -r logs/sname_caseB.pcap` to verify the detection gap and test proposed rules.

## 7. References

- RFC 2131 §4.1: Dynamic Host Configuration Protocol — Option Overloading
- RFC 2132 §9.3: DHCP Options — Option 52 (Option Overload)
- CVE-2024-3661: TunnelVision — DHCP Option 121 routing injection (same attack class)
- Suricata DHCP Parser: https://docs.suricata.io/en/latest/rules/dhcp-keywords.html
- Suricata EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-output.html

## 8. Related Reports

- **This repository**: https://github.com/APEvul-cyber/DHCP_suricata_vul
- Verified client-side impact (BusyBox udhcpc): https://github.com/APEvul-cyber/DHCP_busybox_vul
- Same detection gap — Snort: https://github.com/APEvul-cyber/DHCP_snort_vul
