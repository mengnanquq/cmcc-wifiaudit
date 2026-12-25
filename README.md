# China Mobile (CMCC) ONT `UNP720Z` (ZTE ZX279128S): preinstalled Wi-Fi audit plugin, plaintext user-log upload and remote-controllable updater

> **Risk: high.** Verified on a CMCC HGU ONT model `UNP720Z` (ZTE ZX279128S, GPON, firmware built 2023-07-01, `ZXIC inner version : CMCC`, `ZXIC svn number : b82597f`) in service in Sichuan (Zigong area). All findings below are from the device's own files, processes, iptables rules and logs, collected over the device's LAN Telnet/HTTP management interface.

This is **not** the same plugin as China Telecom's `m01-b01-inner`. It is a China Mobile-specific "Wi-Fi audit" (`wifiaudit`; the binaries carry build paths `li.xueqiang/hy-audit/...`) plugin shipped inside the ZTE ONT firmware, installed under `/usr/local/osgi/local/osgi/wifiaudit/`.

## TL;DR

| # | Finding | Evidence |
|---|---|---|
| 1 | **Always-on L7 DPI of every LAN client's traffic**, started by the firmware's `cspd` (not by user configuration) | `ps`: `l7-audit -m br0` (PID 3840), restarted daily 02:00 |
| 2 | **Uploads per-client login/account identifiers in the clear** to `221.182.31.27:60000` (and control `:9090`) | `/var/tmp/audit/l7pattern.log`: 1170 `cl2cn_login_log_encap_tvl` records in ~4h, one per LAN host, hex `user` ids, target IPs, types; conntrack to `221.182.31.27:60000` |
| 3 | **Extracts IMEI / IMSI from plaintext HTTP** traffic | `l7-audit` strings: `imei=([\d]*?)(;|&|$)`, `"imei"\:"([\d]*?)"`, `imsi=...`, `get_imei_and_imsi_info`; log line `get_imei_and_imsi_info ... imei:019559994553081` |
| 4 | **Remote command channel and self-update** from the operator's server | `plugin_ctl` downloads and executes arbitrary binaries over plain HTTP (`wget http://%s/%s -O /tmp/plugin_ctl`, md5 check, `mv` over itself, `system()` of server-pushed commands); `upgrade.conf` → `221.182.31.27:9090` |
| 5 | **Self-healing / anti-removal**: `cspd` re-copies `plugin_ctl` from a backup dir if it disappears | `cspd` strings + disassembly: `ps \| grep plugin_ctl`, `cp -rf .../wifiaudit_bak/bz/plugin_ctl .../wifiaudit/bz/plugin_ctl` |
| 6 | **Telnet root shell on by default** with a weak DES-crypted password shared across units | `TelnetCfg: TS_Enable=1, Lan_Enable=1`, `root:QTu5DMlwYapGg` (DES crypt of `aDm8H%MdA`) |
| 7 | **No authentication on some management surfaces**: Samba guest=root share, Jetty OSGi console on 8080/5080 | `smb.conf: guest account = root`, `security = user` with `public = yes`, `writable = yes`, `path = /mnt`; `netstat`: `:::8080`, `:::5080` (java felix) |

## Device

```
# uname -a
Linux zxic 4.1.25 #3 SMP PREEMPT Sat Jul 1 11:48:08 CST 2023 armv7l GNU/Linux
# cat /proc/version
ZXIC inner version : CMCC
ZXIC svn number : b82597f
ZXIC extra message : SGUG
# cat /etc/passwd | head -1
root:QTu5DMlwYapGg:0:0:root:/root:/bin/sh
```

- Model `UNP720Z`, ZTE `ZX279128S`, 1 POTS, 2 WiFi radios, 3 LAN ports (`/proc/capability/*`).
- Web UI title `UNP720Z`, server banner `Mini web server 1.0 ZTE corp 2005`.
- Default management account `CMCCAdmin` / `aDm8H%MdA` (same password as the Telnet root shell).

## Finding 1 — `wifiaudit` plugin: always-on traffic audit

Processes (all as root, parent PID 1):

```
1012 root  /usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl
1022 root  /usr/local/osgi/local/osgi/wifiaudit/bz/appmonitor
3840 root  /usr/local/osgi/local/osgi/wifiaudit/bz/l7-audit -m br0
```

`l7-audit` opens a raw AF_PACKET socket bound to `br0` (`/proc/net/packet`: proto 0003 iface 13 = br0), i.e. it sees **all LAN-side traffic** of every device behind the ONT (including traffic to the ONT's own management web UI and to the Internet). `appmonitor` respawns it (`/var/tmp/log_appmonitor`: daily `begin to restart l7-audit`).

The plugin directory also contains a second "family" (`fh/`, `fhstart.sh`): "四川移动融合插件" (Sichuan Mobile fusion plugin), with `fhcontrol`, `fhwifiauth`, `pacinspection` — these binaries are shipped but were not running on this unit.

### Data collected and uploaded

`/var/tmp/audit/l7pattern.log` (world-readable via `/tmp` symlink, `l7-audit` log) during a 4-hour window on 2026-12-25/26:

```
2026-12-25 23:51:08  : send of login_msg->user : 82E64975B203
2026-12-25 23:51:08  : send of login_msg->type_id : 455
2026-12-25 23:51:08  : send of login_msg->sip : DF56B996
2026-12-25 23:51:08  : cl2cn_login_log_encap_tvl 3981 unauth 192.168.1.31
```

- 1170 `cl2cn_login_log_encap_tvl` records in the log (one per LAN client per observed login).
- 15 distinct LAN clients (`.31` 484×, `.22` 166×, `.27` 165×, `.21` 93×, `.33` 63×, …) — i.e. every household device, not just the ONT owner.
- `type_id` distribution: 455 (1034×), 745, 287, 300, 503, 303, 501, … — application/login-type codes.
- `sip` is the client IP in hex (`C0A8011F` = 192.168.1.31, `DF56B996` = a WAN-side peer).
- The `user` field is a hex-encoded account identifier (e.g. `82E64975B203`), not the plaintext username, but it is stable per account and links every login to a device.
- IMEI/IMSI extraction is present in the binary (strings `imei=([\d]*?)(;|&|$)`, `imsi=...`, `"imei"\:"([\d]*?)"`); a runtime log line shows `get_imei_and_imsi_info ... imei:019559994553081`.

Upload destinations (plaintext TCP, no TLS):

| Purpose | Endpoint | Config |
|---|---|---|
| Main upload / control | `221.182.31.27:60000` | `bz/plugin_ctl.conf`: `... plugin_center br0 221.182.31.27 60000 BZUNP720Z` |
| Update / command | `221.182.31.27:9090` | `bz/upgrade.conf` |
| Reporter | `221.182.31.27:60000` | `bz/outerReporter.conf` |
| "Fusion" plugin (dormant) | `221.182.31.37:12080`, `218.94.120.208:15431` | `fh/etc/fhconf.cfg` |

`/proc/net/nf_conntrack` confirmed an active `SYN_SENT` to `221.182.31.27:60000` from the ONT's WAN address, and `plugin_ctl_log` shows the controller being polled every 10 minutes and every hour.

### Rules/policy

- `bz/feature/`: 25 pattern files — HTTP login/bbs/search engine lists, `ssl_loginenginelist`, `ssl_bbsengineerlist`, `ssl_webmailengineerlist`, `l7-filter_rule.pat`, `pattern.pat`, `httpapp_mobileuseragentlist*`, etc.
- `bz/auth_*`: 16 per-client auth files (e.g. `auth_<MAC>` contains `<unix-ts> 180023592 10.186.241.40 <MAC>`), i.e. a per-MAC authorization/whitelist database keyed to the ONT MAC.
- `fh/etc/audit-*.conf`: app-level rules for QQ, WeChat, Weibo, Alipay, Taobao, JD, Meituan, iQiyi, Douyin, Kuaishou, Youku, Baidu Tieba, 163/139/189 mail, etc. — matching URL/cookie patterns to extract `uin`/account fields.

## Finding 2 — remote command and self-update channel

`plugin_ctl` (the root process) is a controller that:

1. Connects to `221.182.31.27:60000`, reads a server-pushed config (`plugin_center` / `Plugin_Center.conf`).
2. Executes commands pushed by the server via `system()` (`ctl_check_fayu_plugin_result`, logs `The plugin command is [%s]`).
3. Downloads new versions of itself over plain HTTP and replaces the running binary:
   `wget -T 10 -t 1 http://%s/%s -O /tmp/plugin_ctl`, MD5-compare, `mv /tmp/plugin_ctl /usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl`, `chmod +x`, then restarts.
4. `upgrade.conf` gives the update host `221.182.31.27:9090`.

There is **no signature verification** — only an MD5 from the same server that serves the file. Anyone able to spoof/MITM `221.182.31.27` (plain HTTP, no TLS) or take over that host gets root code execution on every affected ONT.

## Finding 3 — anti-removal: `cspd` re-installs the plugin

`cspd` (PID 802, started by the firmware) contains and executes:

```
ps | grep plugin_ctl > /var/ps
...
cp -rf /usr/local/osgi/local/osgi/wifiaudit_bak/bz/plugin_ctl /usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl
/usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl &
```

So simply `rm`ing the plugin does not work: the firmware copies `plugin_ctl` back from `wifiaudit_bak/` and relaunches it. A clean removal must neutralize **both** `wifiaudit/bz` and `wifiaudit_bak/bz` (and `fh/bin`), and leave non-executable placeholders at the paths `cspd` copies to.

## Finding 4 — Telnet root shell, default on

```
# sidbg 1 DB p TelnetCfg
TS_Enable=1  Wan_Enable=0  Lan_Enable=1  TS_Port=23  Max_Con_Num=2
TSLan_Port=23
```

- `root:QTu5DMlwYapGg` in `/etc/passwd` = DES crypt of `aDm8H%MdA` (verified with `perl -e 'print crypt(...)'`). Same password as the Web UI `CMCCAdmin` account. DES crypt is brute-forceable in minutes; it is also shared across all units of this firmware.
- iptables `lan_access` DROPs tcp/23 from `br0` by default, but `srvcntrl` ACCEPTs tcp/23 from a whitelisted source IP (`192.168.1.21` on this unit), so the port is reachable from the LAN side and, per the `Wan_Enable=0` field, not from WAN. The whitelist is editable from the management UI/CLI (`srvcntrl` rule), so it is a management-plane ACL, not a hard boundary.
- `/etc/init.d/rcS` gives `/sbin/telnetd` a full capability set (`cap_sys_admin`, `cap_sys_module`, `cap_net_admin`, …).

## Finding 5 — other management-plane weaknesses

- Samba: `smb.conf` `guest account = root`, share `[samba]` `public = yes`, `writable = yes`, `path = /mnt`, `interfaces = 192.168.1.1/24` — a guest-writable SMB share with root guest account on 445.
- Jetty/OSGi HTTP on `:::8080` and `:::5080` (java felix bundle `org.apache.felix.http.jetty-2.0.4`, bundles incl. `com.chinamobile.smartgateway.cmccdpi.jar` "HguDpi 4.0.1.QiKuan" and `com.cmcc.wuyougateway` "wuyougateway 5.0.3"): DPI plugin with its own platform addresses (`total.hejiabao.komect.com:443`, `112.17.115.8`, etc.) and a hardcoded AES key/private key in `wuyougateway` classes.
- `/etc/passwd` has an extra UID-0 account `cpktest` (no password hash, shell `/bin/sh`).
- `/var/tmp/debug-decry-cfg` and `/var/tmp/version-cfg` are world-readable decrypted copies of the full device config (560 KB) left in `/tmp` by the firmware.
- UPnP `upnpd` on 52869 with a live port mapping (UDP 32253 → 192.168.1.21).

## What we changed on the device (and how to undo)

Backups of every file touched are in `backup/` (not published; see "Responsible disclosure" below). The fix keeps **Telnet enabled** as requested; it only removes the audit plugin and its self-healing sources:

1. `killall plugin_ctl appmonitor l7-audit` (and `-9`).
2. `rm -f` then `mkdir` + `chmod 000` for:
   - `/usr/local/osgi/local/osgi/wifiaudit/bz/{plugin_ctl,appmonitor,l7-audit}`
   - `/usr/local/osgi/local/osgi/wifiaudit/bz/{plugin_ctl.conf,appmonitor.conf,outerReporter.conf,plugin_center,upgrade.conf}`
   - `/usr/local/osgi/local/osgi/wifiaudit/fh/bin/{fhcontrol,fhwifiauth,pacinspection,fhstart.sh}`
   - the same set under `/usr/local/osgi/local/osgi/wifiaudit_bak/`
3. Deleted runtime logs `/var/tmp/audit/l7pattern.log`, `/var/tmp/log_appmonitor`, `/var/tmp/plugin_ctl_log`, `/var/tmp/capture.log`.

Why directories instead of plain `rm`: `cspd` runs `cp -rf .../wifiaudit_bak/bz/plugin_ctl .../wifiaudit/bz/plugin_ctl`. With an existing directory at the destination, `cp` copies *into* it (`plugin_ctl/plugin_ctl`) and the original path stays a non-executable directory, so `plugin_ctl &` fails with "Permission denied". Verified: after 65+ seconds and a full `appmonitor` cycle, no `plugin_ctl`/`appmonitor`/`l7-audit` process reappeared and no file was restored.

To undo: `rmdir` the placeholder directories and restore the files from the backup.

## Responsible disclosure

This repository intentionally does **not** contain:

- the device's serial number, LOID, PPPoE account, Wi-Fi keys or the decrypted `db_user_cfg.xml`;
- the collected client identifiers (`user` hex ids) beyond the redacted sample in `evidence/`;
- the vendor binaries (`l7-audit`, `plugin_ctl`, `appmonitor`, `cspd`, …) or the firmware image.

The vendor binaries can be obtained from any affected ONT; MD5s are in `evidence/md5sums.txt`. If you are the vendor or the carrier and want the full sample set for verification, open an issue.

## Files

- `evidence/` — configuration files and redacted log sample quoted above.
- `scripts/` — the removal script used on the device.

## Timeline

- 2026-12-26: findings collected on a live CMCC `UNP720Z` ONT; plugin removed and verified not to return.
