# DHCP parser: Option 52 overload is not exposed to rules

`dhcp.*` keywords see the standard options area only. Options in `sname`/`file` (Option 52) are missed. udhcpc applies them.

Please parse overload fields.

PoC: `rogue_sname_server.py` mode B.