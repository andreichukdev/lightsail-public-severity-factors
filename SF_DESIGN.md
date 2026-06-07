# Severity Factor Design - `lightsail_instance_public`

**Check:** `lightsail_instance_public` | **Base severity:** HIGH
**Goal:** turn a flat "everything public = HIGH" into a realistic, explainable
per-resource priority, using only read-only AWS signals.

---

## 1. What the base check actually flags

The Prowler check raises **FAIL** when an instance has **both**:
- a non-empty public IP (`publicIpAddress != ""`), **and**
- at least one port with `accessType == "public"`.

So every resource we enrich is *already* internet-facing. That rules out any SF
that merely restates the FAIL (e.g. "has a public IP") - those add no value and
are explicitly discouraged. Our factors only use **additional context**: which
ports, from where, instance state, and workload sensitivity.

## 2. Severity model

```
Ladder:  INFO(0)  LOW(1)  MEDIUM(2)  HIGH(3)  CRITICAL(4)
base   = HIGH (3)
final  = clamp( base + sum(deltas of fired factors),  LOW(1),  CRITICAL(4) )
```

Design choices:
- **Floor at LOW, not INFO.** The resource is a confirmed public exposure, so we
  may *de-prioritize* it but never *hide* a true positive.
- **Cap at CRITICAL.** Deltas can stack; the clamp keeps output on the ladder.
- Factors are mostly independent (port sensitivity, state, workload). SF2 is
  intentionally scoped to the sensitive ports SF1 identifies, so the two are
  correlated **by design** rather than double counting: SF1 asks whether an admin
  port is exposed at all, SF2 whether that exposure is world-open or CIDR-scoped.
  Example: SSH open to a single office CIDR = +1 (admin port) and -1 (restricted
  source) = net 0.

## 3. Severity Factors

Each factor lists: **name / complementary opposite | delta | check logic |
customer-facing evidence | customer value | read-only API**.

### SF1 - Exposed port sensitivity
- `admin_port_public` (**+1**) / `web_only_public` (**-1**) / neutral (**0**)
- **Logic:** look at ports where `accessType == "public"`.
  - +1 if any is an admin / data / cleartext port: SSH 22, RDP 3389, Telnet 23,
    FTP 21, SMB 445, VNC 5900, DB 3306/5432/1433/27017/6379, Elastic 9200, or an
    all-ports range (0-65535). Cleartext management/transfer protocols (Telnet,
    FTP) are flagged explicitly: exposing them publicly leaks credentials in plaintext.
  - -1 if the only public ports are standard web (80/443) or ICMP.
  - 0 for other custom non-sensitive public ports.
- **Evidence (customer-facing):**
  `{"port": 22, "protocol": "tcp", "class": "admin", "reason": "SSH management port exposed to public"}`
- **Value:** the single biggest noise reducer. An internet-facing web server on
  443 is expected; internet-facing SSH/RDP/Telnet is a real incident.
- **API:** `lightsail:GetInstance` / `GetInstancePortStates`.

### SF2 - Source scope on sensitive ports (where admin access comes from)
- `admin_world_reachable` (**+1**) / `admin_cidr_restricted` (**-1**) / neutral (**0**)
- **Logic:** inspect `cidrs` / `ipv6Cidrs`, but only for the **sensitive ports
  identified in SF1**. Web ports (80/443) being world-open is the expected,
  designed behaviour, so it never triggers a penalty here.
  - +1 if a sensitive port is reachable from `0.0.0.0/0` or `::/0`.
  - -1 if all sensitive ports are scoped to specific CIDR(s) (e.g. an office range).
  - 0 if no sensitive ports are exposed (web only).
- **Evidence (customer-facing):**
  `{"port": 22, "source_cidr": "0.0.0.0/0", "note": "admin port open to the entire internet"}`
- **Value:** "public" in Lightsail can still be locked to an office IP. Internet-
  facing **admin** access is the real escalator; a public web port on `0.0.0.0/0`
  is not penalized, because that is what a web server is for. This fixes the
  "web-server paradox": SF1's -1 for web is no longer cancelled by a world-open
  penalty it should never have received.
- **Relationship to SF1:** intentionally scoped to sensitive ports, so the two are
  correlated by design (not double counting): SF1 asks *is an admin port exposed
  at all*, SF2 asks *is that admin exposure world-open or CIDR-scoped*. SSH to an
  office CIDR = SF1 +1, SF2 -1 = net 0 (acceptable ops practice); SSH to
  `0.0.0.0/0` = SF1 +1, SF2 +1.
- **API:** `lightsail:GetInstancePortStates`.

### SF3 - Instance running state
- `instance_running` (**0**, baseline) / `instance_stopped` (**-2**)
- **Logic:** `state.name`. Running = baseline; stopped = -2.
- **Evidence (customer-facing):** `{"state": "stopped", "reachable_now": false}`
- **Value:** a stopped instance cannot be reached over the network right now and
  should not page anyone at HIGH. Asymmetric on purpose: "running" does not add
  risk beyond the FAIL, so it is 0, not +.
- **API:** `lightsail:GetInstance`.

### SF4 - Workload sensitivity (tags)
- `prod_or_sensitive` (**+1**) / `nonprod` (**-1**) / no tags (**0**)
- **Logic:** configurable tag map. `+1` for env=prod / data=pii|confidential /
  criticality=high; `-1` for env in dev|test|staging|sandbox; `0` if untagged
  (we never *assume* sensitivity).
- **Evidence (customer-facing):** `{"matched_tags": {"env": "prod", "data": "pii"}}`
- **Value:** prioritize a public production / PII workload over a throwaway dev box.
- **API:** `lightsail:GetInstance` (tags).

### SF5 - Exposure age (advanced, optional)
- `long_public_exposure` (**+1**, > N days) / `recently_exposed` (**0**)
- **Logic:** earliest `OpenInstancePublicPorts` / `PutInstancePublicPorts` event
  in CloudTrail; fallback to instance `createdAt`.
- **Evidence (customer-facing):** `{"public_since": "2025-11-02", "source": "cloudtrail:OpenInstancePublicPorts"}`
- **Value:** a long-lived exposure has had more time to be discovered/scanned.
- **Feasibility caveat:** Lightsail port states carry **no timestamp**, so this
  factor needs `cloudtrail:LookupEvents` (still read-only) rather than the
  Lightsail API. Included as optional to show the evidence-feasibility tradeoff.
- **API:** `cloudtrail:LookupEvents` (+ `lightsail:GetInstance` for createdAt).

> **IPv6 note:** we fold IPv6 into SF2 by inspecting `ipv6Cidrs` for `::/0`, since
> dual-stack instances are often firewalled/monitored only on IPv4. We did not
> make it a separate factor to keep the set selective and avoid double counting.

## 4. Worked combination examples (base HIGH)

| Scenario | Factors | Math | Final |
|---|---|---|---|
| Running, SSH 22 to `0.0.0.0/0`, `env=prod` | SF1 +1, SF2 +1, SF4 +1 | 3+3 = 6 -> cap | **CRITICAL** |
| Stopped, only 443 to `0.0.0.0/0`, `env=dev` | SF3 -2, SF1 -1, SF4 -1 | 3-4 = -1 -> floor | **LOW** |
| Running, only 443 to `0.0.0.0/0`, `env=prod` | SF1 -1, SF2 0, SF4 +1 | 3 -1 +0 +1 = 3 | **HIGH** |

*Note on row 3:* with SF2 scoped to sensitive ports only (the web-server paradox
fix), a world-open 443 gets **no** source penalty, so SF1's web discount survives.
The prod tag (+1) offsets the web discount (-1), netting HIGH. The same box tagged
`dev` would be 3 -1 -1 = **LOW**. The examples show factors both **raise** and
**lower**, **stack**, and that the result is **clamped**; the validator prints each
applied delta so the math stays transparent to the customer.

## 5. Read-only AWS permissions used

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "lightsail:GetInstances",
      "lightsail:GetInstance",
      "lightsail:GetInstancePortStates",
      "lightsail:GetStaticIps",
      "cloudtrail:LookupEvents"
    ],
    "Resource": "*"
  }]
}
```

No mutating calls anywhere. The validator and this design rely only on `Get*` /
`LookupEvents`.

## 6. Assumptions & decisions (for the reviewer)

- We enrich only FAILed resources; SFs never restate the FAIL condition.
- Floor at LOW so a real public exposure is de-prioritized but never hidden.
- Tag semantics are configurable (a map in the validator), not hardcoded magic
  strings, so a customer can map their own tagging convention.
- SF5 is marked optional because its evidence needs CloudTrail; if a customer has
  no trail, the factor degrades gracefully to `createdAt` or is skipped.
- Selectivity over quantity: 4 core factors + 1 optional, each independently
  defensible and explainable with a concrete AWS field.