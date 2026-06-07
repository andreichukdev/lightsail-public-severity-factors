from factors import InstanceContext, evaluate
from severity import BASE_SEVERITY, final_severity


def make_ctx(state="running", tags=None, ports=None, created_at=None):
    return InstanceContext(
        name="t", region="eu-north-1", state=state, public_ip="1.2.3.4",
        is_static_ip=False, tags=tags or {}, public_ports=ports or [], created_at=created_at,
    )


def port(p, cidrs=("0.0.0.0/0",), proto="tcp", v6=()):
    return {"from": p, "to": p, "protocol": proto, "cidrs": list(cidrs), "ipv6cidrs": list(v6)}


def severity_of(ctx, with_age=False):
    deltas = [r.delta for r in evaluate(ctx, with_age=with_age)]
    return final_severity(deltas, BASE_SEVERITY)[0]


def run():
    # SSH world-open + prod -> CRITICAL
    assert severity_of(make_ctx(tags={"env": "prod"}, ports=[port(22), port(443)])) == "CRITICAL"

    # web only + prod -> HIGH (web discount offset by prod; no world penalty on 443)
    assert severity_of(make_ctx(tags={"env": "prod"}, ports=[port(443), port(80)])) == "HIGH"

    # SSH restricted to office CIDR + dev -> MEDIUM
    assert severity_of(make_ctx(tags={"env": "dev"},
                                ports=[port(22, cidrs=["203.0.113.10/32"]), port(443)])) == "MEDIUM"

    # stopped + web + dev -> floored at LOW
    assert severity_of(make_ctx(state="stopped", tags={"env": "dev"}, ports=[port(443)])) == "LOW"

    # cleartext FTP world-open + untagged -> HIGH base + admin +1 + world +1 = CRITICAL
    assert severity_of(make_ctx(ports=[port(21)])) == "CRITICAL"

    # all-ports range world-open counts as admin
    allp = {"from": 0, "to": 65535, "protocol": "tcp", "cidrs": ["0.0.0.0/0"], "ipv6cidrs": []}
    assert severity_of(make_ctx(ports=[allp])) == "CRITICAL"

    # untagged web-only stays HIGH (no signal either way besides web -1 -> MEDIUM)
    assert severity_of(make_ctx(ports=[port(443)])) == "MEDIUM"

    print("all factor tests passed")


if __name__ == "__main__":
    run()