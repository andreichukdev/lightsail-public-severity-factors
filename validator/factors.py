from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


ADMIN_PORTS: dict[int, str] = {
    22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 445: "SMB",
    5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL",
    27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
}
CLEARTEXT_PORTS = {21, 23}          # FTP, Telnet: credentials cross the wire in plaintext
WEB_PORTS = {80, 443}
WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"

PROD_TAGS = {"env": {"prod", "production"}, "data": {"pii", "confidential"}, "criticality": {"high"}}
NONPROD_TAGS = {"env": {"dev", "test", "staging", "sandbox", "qa"}}

EXPOSURE_AGE_DAYS = 90


@dataclass
class InstanceContext:
    name: str
    region: str
    state: str
    public_ip: str
    is_static_ip: bool
    tags: dict[str, str]
    public_ports: list[dict]        # each: {from, to, protocol, cidrs, ipv6cidrs}
    created_at: Any = None


@dataclass
class FactorResult:
    name: str
    fired: bool
    delta: int
    evidence: Any = None
    explanation: str = ""


def _range_str(p: dict) -> str:
    return str(p["from"]) if p["from"] == p["to"] else f'{p["from"]}-{p["to"]}'


def _covers(p: dict, target: int) -> bool:
    return p["from"] <= target <= p["to"]


def _is_all_ports(p: dict) -> bool:
    return (p["from"] <= 0 and p["to"] >= 65535) or str(p.get("protocol", "")).lower() == "all"


def _admin_label(p: dict) -> str | None:
    if _is_all_ports(p):
        return "all-ports"
    for port, name in ADMIN_PORTS.items():
        if _covers(p, port):
            tag = " (cleartext)" if port in CLEARTEXT_PORTS else ""
            return f"{name}{tag}"
    return None


def _is_web(p: dict) -> bool:
    return p["from"] == p["to"] and p["from"] in WEB_PORTS


def _is_icmp(p: dict) -> bool:
    return str(p.get("protocol", "")).lower() == "icmp"


def _is_world_open(p: dict) -> bool:
    return WORLD_V4 in p.get("cidrs", []) or WORLD_V6 in p.get("ipv6cidrs", [])


def _world_sources(p: dict) -> list[str]:
    out = []
    if WORLD_V4 in p.get("cidrs", []):
        out.append(WORLD_V4)
    if WORLD_V6 in p.get("ipv6cidrs", []):
        out.append(WORLD_V6)
    return out


def _all_sources(p: dict) -> list[str]:
    return list(p.get("cidrs", [])) + list(p.get("ipv6cidrs", []))


def _parse_dt(v: Any) -> datetime | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None



def sf1_port_sensitivity(ctx: InstanceContext) -> FactorResult:
    admin = [(p, _admin_label(p)) for p in ctx.public_ports if _admin_label(p)]
    web = [p for p in ctx.public_ports if _is_web(p)]
    other = [
        p for p in ctx.public_ports
        if not _admin_label(p) and not _is_web(p) and not _is_icmp(p)
    ]

    if admin:
        ev = [{
            "port": _range_str(p), "protocol": p.get("protocol", ""),
            "class": "admin", "reason": f"{label} port exposed to the public",
        } for p, label in admin]
        return FactorResult("admin_port_public", True, +1, ev,
                            "An admin/data/cleartext port is publicly exposed")

    if web and not other:
        ev = [{"port": _range_str(p), "protocol": p.get("protocol", ""), "class": "web"} for p in web]
        return FactorResult("web_only_public", True, -1, ev,
                            "Only standard web ports are publicly exposed (expected for a web server)")

    return FactorResult("port_sensitivity_neutral", False, 0, None,
                        "No admin exposure and not a clean web-only surface")


def sf2_source_scope(ctx: InstanceContext) -> FactorResult:
    admin = [p for p in ctx.public_ports if _admin_label(p)]
    if not admin:
        return FactorResult("source_scope_na", False, 0, None,
                            "No sensitive ports exposed; source scope not applicable")

    world = [p for p in admin if _is_world_open(p)]
    if world:
        ev = [{"port": _range_str(p), "source_cidr": _world_sources(p),
               "note": "admin port open to the entire internet"} for p in world]
        return FactorResult("admin_world_reachable", True, +1, ev,
                            "A sensitive port is reachable from the entire internet")

    ev = [{"port": _range_str(p), "source_cidr": _all_sources(p)} for p in admin]
    return FactorResult("admin_cidr_restricted", True, -1, ev,
                        "All sensitive ports are restricted to specific CIDRs")


def sf3_instance_state(ctx: InstanceContext) -> FactorResult:
    if ctx.state.lower() == "stopped":
        return FactorResult("instance_stopped", True, -2,
                            {"state": ctx.state, "reachable_now": False},
                            "Instance is stopped and not network-reachable")
    return FactorResult("instance_running", False, 0,
                        {"state": ctx.state}, "Instance is running (baseline)")


def sf4_workload_sensitivity(ctx: InstanceContext) -> FactorResult:
    tags = {k.lower(): str(v).lower() for k, v in ctx.tags.items()}

    matched = {k: tags[k] for k, vals in PROD_TAGS.items() if tags.get(k) in vals}
    if matched:
        return FactorResult("prod_or_sensitive", True, +1, {"matched_tags": matched},
                            "Workload is tagged production/sensitive")

    nonprod = {k: tags[k] for k, vals in NONPROD_TAGS.items() if tags.get(k) in vals}
    if nonprod:
        return FactorResult("nonprod", True, -1, {"matched_tags": nonprod},
                            "Workload is tagged non-production")

    return FactorResult("workload_untagged", False, 0, None,
                        "No sensitivity tags found; not inferred")


def sf5_exposure_age(ctx: InstanceContext, age_days: int = EXPOSURE_AGE_DAYS) -> FactorResult:
    created = _parse_dt(ctx.created_at)
    if created is None:
        return FactorResult("exposure_age_unknown", False, 0, None,
                            "No creation timestamp available")
    days = (datetime.now(timezone.utc) - created).days
    if days >= age_days:
        return FactorResult("long_public_exposure", True, +1, {
            "public_since_proxy": created.date().isoformat(), "age_days": days,
            "note": "createdAt used as a proxy; exact port-open time would come from cloudtrail:LookupEvents",
        }, f"Instance has existed (and been public) for {days} days")
    return FactorResult("recently_exposed", False, 0, {"age_days": days},
                        "Recently created; short exposure window")


def evaluate(ctx: InstanceContext, with_age: bool = False) -> list[FactorResult]:
    results = [
        sf1_port_sensitivity(ctx),
        sf2_source_scope(ctx),
        sf3_instance_state(ctx),
        sf4_workload_sensitivity(ctx),
    ]
    if with_age:
        results.append(sf5_exposure_age(ctx))
    return results