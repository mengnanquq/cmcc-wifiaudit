# China Mobile (CMCC) ONT `UNP720Z` (ZTE ZX279128S): preinstalled Wi-Fi audit plugin, plaintext user-log upload and remote-controllable updater

> **Risk: high.** Verified on a CMCC HGU ONT model `UNP720Z` (ZTE ZX279128S, GPON, firmware built 2023-07-01, `ZXIC inner version : CMCC`, `ZXIC svn number : b82597f`) in service in Sichuan (Zigong area). All findings below are from the device's own files, processes and logs, collected over the device's LAN management interface.

This is **not** the same plugin as China Telecom's `m01-b01-inner`. It is a China Mobile-specific "Wi-Fi audit" (`wifiaudit`; the binaries carry build paths `li.xueqiang/hy-audit/...`) plugin shipped inside the ZTE ONT firmware, installed under `/usr/local/osgi/local/osgi/wifiaudit/`.

## TL;DR

| # | Finding | Evidence |
|---|---|---|
| 1 | **Always-on L7 DPI of every LAN client's traffic**, started by the firmware's `cspd` (not by user configuration) | `ps`: `l7-audit -m br0` (PID 3840), restarted daily 02:00 |
| 2 | **Uploads per-client login/account identifiers in the clear** to `221.182.31.27:60000` (and control `:9090`) | `/var/tmp/audit/l7pattern.log`: 1170 `cl2cn_login_log_encap_tvl` records in ~4h, one per LAN host, hex `user` ids, target IPs, types; conntrack to `221.182.31.27:60000` |
| 3 | **Extracts IMEI / IMSI from plaintext HTTP** traffic | `l7-audit` strings: `imei=([\d]*?)(;|&|$)`, `"imei"\:"([\d]*?)"`, `imsi=...`, `get_imei_and_imsi_info`; log line `get_imei_and_imsi_info ... imei:019559994553081` |
| 4 | **Remote command channel and self-update** from the operator's server | `plugin_ctl` downloads and executes arbitrary binaries over plain HTTP (`wget http://%s/%s -O /tmp/plugin_ctl`, md5 check, `mv` over itself, `system()` of server-pushed commands); `upgrade.conf` → `221.182.31.27:9090` |
| 5 | **Self-healing / anti-removal**: `cspd` re-copies `plugin_ctl` from a backup dir if it disappears | `cspd` strings + disassembly: `ps \| grep plugin_ctl`, `cp -rf .../wifiaudit_bak/bz/plugin_ctl .../wifiaudit/bz/plugin_ctl` |
| 6 | **Removing the plugin puts the ONT into a ~2-minute reboot loop**, because `cspd` expects a `plugin_ctl` process containing `wifiaudit` and `pc` reboots the whole box when `cspd` dies | `cspd` `check_sichuan_anshen_process` (strings `Launch wifiaudit starting!!!`, `cp -rf ...`), `/proc/uptime` resets every ~113-135 s, `pc` `system("reboot")`; see Finding 4 |

## Device

```
# uname -a
Linux zxic 4.1.25 #3 SMP PREEMPT Sat Jul 1 11:48:08 CST 2023 armv7l GNU/Linux
# cat /proc/version
ZXIC inner version : CMCC
ZXIC svn number : b82597f
ZXIC extra message : SGUG
```

- Model `UNP720Z`, ZTE `ZX279128S`, 1 POTS, 2 WiFi radios, 3 LAN ports (`/proc/capability/*`).
- Web UI title `UNP720Z`, server banner `Mini web server 1.0 ZTE corp 2005`.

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

## Finding 4 — after removing the plugin the ONT reboots every ~2 minutes

`cspd` (PID 802, started by `pc` PID 801) runs `check_sichuan_anshen_process` every 60 s. It does:

```
ps | grep plugin_ctl > /var/ps        # system()
(2 s later) fopen("/var/ps") -> fgets() -> unlink("/var/ps")
strstr(line, "wifiaudit")
```

- If the first line of `/var/ps` contains `wifiaudit` (i.e. a `plugin_ctl` process is alive), it sleeps **43200 s** and does nothing else.
- If not, it runs `system("echo 300 > /proc/ffe/ffe_tcp_threshhold")`,
  `system("echo 300 > /proc/ffe/ffe_udp_threshhold")`,
  `system("/usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl &")`, and on the next round
  `system("cp -rf .../wifiaudit_bak/bz/plugin_ctl .../wifiaudit/bz/plugin_ctl")`, alternating every 60 s.

With the plugin removed (`plugin_ctl` left as a `d---------` placeholder directory, see above),
`plugin_ctl &` can never start, so `cspd` never sees `wifiaudit` and stays in that 60 s loop.
The device observed here died ~113-123 s after boot in every run (35 → 54 threads, then all
threads in `S` state, no oops / no segfault in `dmesg` — i.e. `cspd` was killed / exited and pc's
`waitpid` saw it die). `pc` then does:

- `waitpid()` → `"SIGNALED by %s"` (or exit) → name is in its 8-entry exception list
  (`cspd`, `gpon_omci`, `osgid`, `voip`, `telnetd`, `httpd`, `phoneapp`, `ctsgw_proxyd`)
  → logs `pc found exception:the system is begining to restart` → `sleep(1)` → `system("reboot")`.

Proof that this is `pc`'s doing: a manual `killall -9 cspd` produces `sh -c reboot` within 2 s.
Result on the wire: the ONT reboots every ~2 minutes (uptime resets at ~113-135 s), the LAN link
drops for a few seconds each time — the user-perceived "unstable network". `onurestartcnt.txt`
counts these restarts (34 at the time of the investigation).

```
# disassembly of /bin/pc (md5 a584214724874812334aec895290a941), main/HandleExcpSignal:
11ce8:  printf("pc found exception:the system is begining to restart") ; sleep(1); system("reboot")
# cspd call sites to system() in check_sichuan_anshen_process (0x127c4c..0x127e20):
  0x127c90/0x127d44/0x127d70/0x127d9c : "echo 300 > /proc/ffe/ffe_*_threshhold" / "...plugin_ctl &"
  0x127df4 : "cp -rf .../wifiaudit_bak/bz/plugin_ctl .../wifiaudit/bz/plugin_ctl"
  0x127cdc : strstr(line, "wifiaudit") -> sleep(0xa8c0) [43200 s]
```

### Workaround: a dummy `plugin_ctl` that is not the audit plugin

Make `cspd` see a `wifiaudit` process **without running the audit binaries**: replace
`/usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl` (the 000 placeholder directory) with a
tiny script whose path still contains `wifiaudit`:

```sh
#!/bin/sh
while :; do sleep 3600; done
```

`chmod 777`. On the next round the `ps | grep plugin_ctl` output is
`{plugin_ctl} /bin/sh /usr/local/osgi/local/osgi/wifiaudit/bz/plugin_ctl`, which contains
`wifiaudit`, so `cspd` goes to the `sleep(43200)` branch and the reboot loop stops. The real
audit binaries (`l7-audit`, `appmonitor`, and the configs) stay as 000 placeholders and never run.

The script loops forever on purpose: `cspd` wakes from the 12-hour `sleep(43200)` and polls again.
If the dummy process is still there it simply sleeps another 12 hours; if it had exited (e.g. a
one-shot `sleep 999999`), `cspd` would take the "Launch" branch again and re-run
`system(".../plugin_ctl &")`, which restarts the same script and, 60 s later, matches `wifiaudit`
again — so the dummy never disappears and the reboot loop never comes back.

Verified on the live ONT: with the script in place uptime went 264 s, >400 s, and after a manual
`reboot` the ONT came back, `cspd` started `plugin_ctl` itself at uptime ~58 s, and the box stayed
up (250 s+, no `/var/ps`, no connections to 221.182.x). Before the change it never passed ~135 s.

## What we changed on the device (and how to undo)

Backups of every file touched are in `backup/` (not published; see "Responsible disclosure" below). The fix only removes the audit plugin and its self-healing sources; all other services are left untouched:

1. `killall plugin_ctl appmonitor l7-audit` (and `-9`).
2. `rm -f` then `mkdir` + `chmod 000` for:
   - `/usr/local/osgi/local/osgi/wifiaudit/bz/{plugin_ctl,appmonitor,l7-audit}`
   - `/usr/local/osgi/local/osgi/wifiaudit/bz/{plugin_ctl.conf,appmonitor.conf,outerReporter.conf,plugin_center,upgrade.conf}`
   - `/usr/local/osgi/local/osgi/wifiaudit/fh/bin/{fhcontrol,fhwifiauth,pacinspection,fhstart.sh}`
   - the same set under `/usr/local/osgi/local/osgi/wifiaudit_bak/`
3. Deleted runtime logs `/var/tmp/audit/l7pattern.log`, `/var/tmp/log_appmonitor`, `/var/tmp/plugin_ctl_log`, `/var/tmp/capture.log`.
4. **After the reboot loop was found (Finding 4)**: put a dummy `plugin_ctl` script in place of the `wifiaudit/bz/plugin_ctl` placeholder (see Finding 4) so `cspd` goes to `sleep(43200)` and does not reboot the ONT every 2 minutes. The 000 placeholders for the real binaries/configs remain.

Why directories instead of plain `rm`: `cspd` runs `cp -rf .../wifiaudit_bak/bz/plugin_ctl .../wifiaudit/bz/plugin_ctl`. With an existing directory at the destination, `cp` copies *into* it (`plugin_ctl/plugin_ctl`) and the original path stays a non-executable directory, so `plugin_ctl &` fails with "Permission denied". Verified: after 65+ seconds and a full `appmonitor` cycle, no `plugin_ctl`/`appmonitor`/`l7-audit` process reappeared and no file was restored.

To undo: `rmdir` the placeholder directories and restore the files from the backup.

## Responsible disclosure

This repository intentionally does **not** contain:

- the device's serial number, broadband account identifiers, Wi-Fi keys or the decrypted `db_user_cfg.xml`;
- the collected client identifiers (`user` hex ids) beyond the redacted sample in `evidence/`;
- the vendor binaries (`l7-audit`, `plugin_ctl`, `appmonitor`, `cspd`, …) or the firmware image.

The vendor binaries can be obtained from any affected ONT; MD5s are in `evidence/md5sums.txt`. If you are the vendor or the carrier and want the full sample set for verification, open an issue.

## Files

- `evidence/` — configuration files and redacted log sample quoted above.
- `scripts/` — the removal script used on the device.

## Timeline

- 2026-12-26: findings collected on a live CMCC `UNP720Z` ONT; plugin removed and verified not to return.
- 2026-12-27: ONT found rebooting every ~2 min after the removal; root cause traced to `cspd`'s `check_sichuan_anshen_process` loop + `pc`'s `system("reboot")` on exception; dummy `plugin_ctl` workaround applied and verified (no reboot for >400 s, survives `reboot`).
