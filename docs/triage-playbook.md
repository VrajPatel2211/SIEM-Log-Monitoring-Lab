# Alert triage playbook

A first-pass workflow for an L1 analyst. Use `triage/wazuh_triage.py` to get the overview, then work the high-severity alerts one at a time.

## 1. Get the overview

```bash
python3 triage/wazuh_triage.py /var/ossec/logs/alerts/alerts.json --min-level 7
```

Look at the top rules, the top source IPs and the "needs review" table.

## 2. For each alert at level 10 or above

1. **What fired?** Read the rule description and the MITRE technique.
2. **Which host?** Note the agent name and what that host does.
3. **Who or what is the source?** Is the source IP internal, expected, or a known scanner?
4. **Look at the raw log** (`full_log`) and the 10 minutes of logs around it on that host.
5. **Did it succeed?** For brute force, check for a successful login from the same source after the failures (rule 5715 for SSH). For web attacks, check the response status code.
6. **Decide.**
   - *False positive*: note why (for example, an authorised vulnerability scan) and close.
   - *Suspicious, no impact*: record it and watch the source.
   - *Confirmed or likely impact*: escalate.

## 3. Escalate when

- A brute-force run is followed by a successful login.
- A root shell or new privileged account appears that nobody authorised.
- A web attack gets a 200 response with unusual response size.
- The same source triggers rules on more than one host.

## 4. What an escalation note contains

- Time range and affected hosts
- Rule IDs and MITRE techniques
- Source IP and what it touched
- What you checked and what you found
- Recommended next step (block source, reset credentials, isolate host)

## 5. Tuning

If a rule is noisy, tune the rule (raise `frequency`, add an exception for a known scanner IP) instead of ignoring the alerts. Re-test with `wazuh-logtest` after every change.
