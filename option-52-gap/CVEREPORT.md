# Suricata: DHCP Option 52 (`sname`/`file`) not inspected

**Affected:** Suricata DHCP app-layer / `dhcp.*` keywords.  
**CWE:** CWE-693

Same gap as Snort. Option 52 options in `sname`/`file` are applied by udhcpc and are invisible to rules that only read the standard options area.

## Reproduce

`rogue_sname_server.py` mode B. Client gets attacker DNS from `sname`.

**Expected:** parse overload; optional alert on Option 52.

## References

- RFC 2131 §4.1
- https://github.com/APEvul-cyber/DHCP_busybox_vul
- https://github.com/APEvul-cyber/DHCP_suricata_vul/tree/main/option-52-gap