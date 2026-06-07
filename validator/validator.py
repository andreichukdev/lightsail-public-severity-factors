"""POC validator for the `lightsail_instance_public` Severity Factors.

Takes a list of affected resources, gathers context via read-only Lightsail APIs,
applies the Severity Factors, and prints a per-resource final severity with the
customer-facing evidence behind every applied delta.

Usage
-----
Real (calls AWS, read-only):
    python validator.py --input sample_input.json
    python validator.py --input sample_input.json --with-age --out out.json

Mock (no AWS creds needed; reads canned get_instance-shaped fixtures):
    python validator.py --mock --input mock_instances.json --with-age

Read-only APIs used: lightsail:GetInstance (+ cloudtrail:LookupEvents for --with-age,
when wired to a real trail). Mock mode performs no network calls at all.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys

from factors import InstanceContext, evaluate
from severity import BASE_SEVERITY, final_severity


def build_context_from_raw(inst: dict) -> InstanceContext:
    """Map a boto3 get_instance['instance'] object to an InstanceContext.

    Only ports with accessType == 'public' are considered, matching the Prowler
    check's definition of "public".
    """
    tags = {t.get("key", ""): t.get("value", "") for t in inst.get("tags", [])}
    public_ports = []
    for p in inst.get("networking", {}).get("ports", []):
        if p.get("accessType") == "public":
            public_ports.append({
                "from": p.get("fromPort", 0),
                "to": p.get("toPort", 0),
                "protocol": p.get("protocol", ""),
                "cidrs": p.get("cidrs", []),
                "ipv6cidrs": p.get("ipv6Cidrs", []),
            })
    return InstanceContext(
        name=inst.get("name", ""),
        region=inst.get("location", {}).get("regionName", ""),
        state=inst.get("state", {}).get("name", ""),
        public_ip=inst.get("publicIpAddress", ""),
        is_static_ip=inst.get("isStaticIp", False),
        tags=tags,
        public_ports=public_ports,
        created_at=inst.get("createdAt"),
    )


def fetch_real(region: str, instance_name: str) -> InstanceContext:
    """Fetch one instance via the read-only Lightsail API. boto3 imported lazily."""
    import boto3  # local import so --mock works without boto3 installed

    client = boto3.client("lightsail", region_name=region)
    instance = client.get_instance(instanceName=instance_name)["instance"]
    return build_context_from_raw(instance)


def assess(ctx: InstanceContext, with_age: bool = False) -> dict:
    results = evaluate(ctx, with_age=with_age)
    deltas = [r.delta for r in results]
    final, total = final_severity(deltas, base=BASE_SEVERITY)

    applied = [r for r in results if r.delta != 0]
    explanation = [
        f"{r.name}: {r.explanation} ({'+' if r.delta > 0 else ''}{r.delta})"
        for r in applied
    ]
    explanation.append(f"Final: {BASE_SEVERITY} -> {final} (total delta {total:+d})")

    return {
        "resource": f"{ctx.region}/{ctx.name}",
        "public_ip": ctx.public_ip,
        "base_severity": BASE_SEVERITY,
        "applied_factors": [
            {"name": r.name, "delta": r.delta, "evidence": r.evidence} for r in applied
        ],
        "total_delta": total,
        "final_severity": final,
        "explanation": explanation,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="lightsail_instance_public Severity Factor validator")
    ap.add_argument("--input", required=True, help="JSON file of resources (real) or instances (mock)")
    ap.add_argument("--mock", action="store_true", help="use canned fixtures, no AWS calls")
    ap.add_argument("--with-age", action="store_true", help="include the optional exposure-age factor")
    ap.add_argument("--out", help="optional path to write the JSON report")
    args = ap.parse_args(argv)

    with open(args.input) as fh:
        data = json.load(fh)

    reports = []
    for item in data:
        try:
            if args.mock:
                ctx = build_context_from_raw(item)
            else:
                ctx = fetch_real(item["region"], item["instance_name"])
            reports.append(assess(ctx, with_age=args.with_age))
        except Exception as exc:  # graceful per-resource failure
            ident = item.get("instance_name") or item.get("name", "unknown")
            reports.append({"resource": ident, "error": f"{type(exc).__name__}: {exc}"})

    # Highest severity first, so a customer sees what to act on at the top.
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    reports.sort(key=lambda r: order.get(r.get("final_severity", ""), 9))

    output = json.dumps(reports, indent=2, default=str)
    print(output)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())