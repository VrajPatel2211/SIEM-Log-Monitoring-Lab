# Lab setup

## 1. Virtual network

In VirtualBox, create a host-only network (for example `192.168.56.0/24`) with DHCP off. Attach every lab VM to it. Give the Wazuh manager and the Windows VM a second NAT adapter only while installing packages, then remove it.

| VM | Role | Address |
|---|---|---|
| Wazuh manager | Collects and analyses logs | 192.168.56.10 |
| Ubuntu web server | Apache or Nginx, Wazuh agent | 192.168.56.11 |
| Ubuntu SSH host | OpenSSH, Wazuh agent | 192.168.56.12 |
| Windows 10 | Wazuh agent, Windows event logs | 192.168.56.13 |
| Kali Linux | Attacker, runs the simulations | 192.168.56.101 |

## 2. Install the Wazuh manager

Follow the official quickstart for the Wazuh version you are using (Wazuh documentation, "Quickstart"). On a fresh Ubuntu VM it is a single installer script that sets up the manager, indexer and dashboard.

## 3. Install agents

Use the dashboard's "Deploy new agent" page. It generates the install command for Linux or the MSI command for Windows, with the manager address filled in. Confirm each agent shows as **Active**.

On the web server, make sure the web access log is monitored. Add to `/var/ossec/etc/ossec.conf` on the agent:

```xml
<localfile>
  <log_format>apache</log_format>
  <location>/var/log/apache2/access.log</location>
</localfile>
```

Restart the agent after editing: `sudo systemctl restart wazuh-agent`.

## 4. Add the custom rules

```bash
sudo cp rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo systemctl restart wazuh-manager
```

If you already have rules in `local_rules.xml`, merge the `<group>` block instead of overwriting.

## 5. Test a rule before trusting it

Run `sudo /var/ossec/bin/wazuh-logtest`, paste a sample log line, and check the output ends in the rule ID you expect. Example web log line for rule 100110:

```
192.168.56.101 - - [01/Dec/2026:10:00:00 +0000] "GET /products.php?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1" 200 512 "-" "curl/8.5"
```

Expected: the alert chain reaches rule `100110`.

## 6. Read alerts

Alerts are written to `/var/ossec/logs/alerts/alerts.json` on the manager. Feed that file to `triage/wazuh_triage.py`, or browse them in the dashboard under Threat Hunting.
