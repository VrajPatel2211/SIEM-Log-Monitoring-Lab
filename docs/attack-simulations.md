# Attack simulations

Run these only against the VMs in your own isolated lab network. Never point them at systems you do not own.

Run each one from the Kali VM, then check the Wazuh dashboard or `alerts.json` for the expected rule.

| Goal | Run from Kali | Expected rule |
|---|---|---|
| SSH brute force | `hydra -l labuser -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.12 -t 4` (stop after a minute) | 5760 then 100100 |
| Windows brute force | `crackmapexec smb 192.168.56.13 -u labuser -p wrongpass1 wrongpass2 wrongpass3 wrongpass4 wrongpass5 wrongpass6` | 60122 then 100101 |
| SQL injection | `curl "http://192.168.56.11/products.php?id=1%20UNION%20SELECT%201,2,3"` | 100110 |
| Path traversal | `curl "http://192.168.56.11/download.php?file=../../etc/passwd"` | 100111 |
| XSS | `curl "http://192.168.56.11/search.php?q=%3Cscript%3Ealert(1)%3C/script%3E"` | 100112 |
| Root shell via sudo | On the SSH host as a sudo user: `sudo /bin/bash` | 100120 |

The web requests only need to appear in the access log. The page does not have to be vulnerable, so any web server with logging on will do.

## Recording what you see

For each simulation note the time you ran it, the rule that fired (or did not), and any tuning you made. A rule that does not fire is a finding too: check the decoder, the log path and the parent rule with `wazuh-logtest`.
