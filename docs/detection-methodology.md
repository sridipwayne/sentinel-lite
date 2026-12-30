# SENTINEL LITE Detection Methodology

## Scope

Day 3 provides deterministic, explainable heuristics over normalized security
events. The engine observes events and creates alerts; it does not block users,
execute commands or perform network actions.

## Rules

### Repeated failed login

Groups failed authentication events by `username` and `source_ip`. Five or more
failures within five minutes create an `AUTHENTICATION_ABUSE` alert. The alert
records the first and last observed timestamps, count and event IDs.

### Brute-force suspected

Groups failed authentication events by source IP, regardless of targeted
username. Ten or more failures within five minutes create a
`BRUTE_FORCE_SUSPECTED` alert and list targeted usernames. This is a behavioural
heuristic and is not proof of an attack.

### Successful login after repeated failures

For each successful login with a username and source IP, the engine searches
the preceding 15 minutes for at least five failures matching both fields. The
alert explains that the pattern may indicate compromised credentials without
claiming compromise is established.

### Unusual login time

Successful logins are checked against the configurable half-open UTC window
08:00 inclusive through 20:00 exclusive. No user-specific baseline is applied;
that limitation can produce false positives for shift workers, service
accounts or travel.

### Privileged activity

Only explicit normalized event mappings such as `privileged_activity`,
`privileged_user_activity`, `admin_activity` and `administrative_action` are
reported. The engine does not infer roles or call administrative activity
malicious.

## Scoring

The default rule weights are:

| Rule | Weight | Default severity |
| --- | ---: | --- |
| Repeated failed login | 25 | HIGH |
| Brute-force suspected | 35 | HIGH |
| Successful login after failures | 45 | CRITICAL |
| Unusual login time | 15 | MEDIUM |
| Privileged activity | 15 | MEDIUM |

Overlapping evidence is correlated by identity and shared event IDs. Each
unique contributing rule is counted once, scores are capped at 100, and the
configured rule severity floor is applied. Severity bands are LOW 0–19,
MEDIUM 20–39, HIGH 40–69 and CRITICAL 70–100.

## Features shared with ML anomaly detection

`backend/detection/features.py` exposes deterministic per-event features:

- failed and successful login counts
- authentication failure ratio
- attempts per time window
- unique usernames per source IP
- unique source IPs per username
- seconds since the previous authentication event
- UTC login hour
- privileged activity indicator

Features are calculated chronologically using only events before the current
event, preventing future-event leakage. Day 4 reuses these features for
unsupervised anomaly detection while keeping ML evidence separate from
deterministic rule scoring.

## Limitations and false positives

- Thresholds are demonstration defaults and are not tuned to a specific estate.
- Shared NAT addresses can make unrelated users appear source-correlated.
- Scheduled jobs or users in different time zones can trigger unusual-time
  alerts.
- The engine does not enrich IP reputation, validate identity ownership or
  establish malicious intent.
- Authentication event mappings depend on normalized `event_type` and `status`
  values supplied by the ingestion layer.

