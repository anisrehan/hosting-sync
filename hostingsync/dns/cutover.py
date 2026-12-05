"""DNS cutover plan builder and multi-resolver propagation checker."""
from typing import Optional
import dns.resolver

from hostingsync.core.models import DnsCutoverPlan, DnsRecord

DEFAULT_RESOLVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]


def build_cutover_plan(
    domain: str,
    src_records: list[DnsRecord],
    src_ip: str,
    dst_ip: str,
    target_nameservers: Optional[list[str]] = None,
) -> DnsCutoverPlan:
    """Identify DNS records pointing at source IP/server and compute target replacements."""
    updates: list[dict] = []
    for rec in src_records:
        rtype = rec.rtype.upper()
        if rtype == "A" and src_ip and rec.value.strip() == src_ip.strip() and dst_ip:
            updates.append(
                {
                    "name": rec.name,
                    "type": "A",
                    "old_value": rec.value,
                    "new_value": dst_ip,
                    "ttl": rec.ttl,
                }
            )
        elif rtype == "TXT" and src_ip and src_ip in rec.value and dst_ip:
            updates.append(
                {
                    "name": rec.name,
                    "type": "TXT",
                    "old_value": rec.value,
                    "new_value": rec.value.replace(src_ip, dst_ip),
                    "ttl": rec.ttl,
                }
            )
        elif rtype == "MX":
            updates.append(
                {
                    "name": rec.name,
                    "type": "MX",
                    "old_value": f"{rec.priority or 10} {rec.value}",
                    "new_value": f"{rec.priority or 10} mail.{domain}." if dst_ip else rec.value,
                    "ttl": rec.ttl,
                }
            )

    if not updates and dst_ip:
        updates.append(
            {
                "name": f"{domain}.",
                "type": "A",
                "old_value": src_ip or "(current A record)",
                "new_value": dst_ip,
                "ttl": 300,
            }
        )

    return DnsCutoverPlan(
        domain=domain,
        source_ip=src_ip,
        target_ip=dst_ip,
        records_to_update=updates,
        target_nameservers=target_nameservers or [],
    )


def check_propagation(
    domain: str,
    target_ip: str,
    resolvers: Optional[list[str]] = None,
) -> dict:
    """Query public DNS resolvers for A, NS, and MX records and check against target_ip."""
    targets = resolvers or DEFAULT_RESOLVERS
    results: list[dict] = []
    propagated_count = 0

    for ns_ip in targets:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [ns_ip]
        res.lifetime = 4.0
        res.timeout = 2.0
        entry: dict = {"resolver": ns_ip, "a": [], "ns": [], "mx": [], "matches_target": False, "error": ""}
        try:
            for rtype, key in (("A", "a"), ("NS", "ns"), ("MX", "mx")):
                try:
                    ans = res.resolve(domain, rtype)
                    entry[key] = [str(r).rstrip(".") for r in ans]
                except Exception:
                    entry[key] = []
            if target_ip and target_ip in entry["a"]:
                entry["matches_target"] = True
                propagated_count += 1
        except Exception as exc:
            entry["error"] = str(exc)
        results.append(entry)

    return {
        "domain": domain,
        "target_ip": target_ip,
        "propagated": propagated_count == len(targets) and len(targets) > 0,
        "propagated_count": propagated_count,
        "total_resolvers": len(targets),
        "resolvers": results,
    }
