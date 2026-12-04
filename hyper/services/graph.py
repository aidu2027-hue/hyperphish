"""Threat graph + campaign detection over stored scans.

Graph   : URL -> domain -> IP -> network owner; domain -> name servers; domain -> TLS issuer
Campaign: risky scans (Suspicious / Dangerous) that share an IP, the same page structure
          fingerprint, or the same set of name servers on a non-shared provider are grouped
          (connected components, union-find). Groups of 2+ scans are reported with the reason.
"""

from collections import defaultdict

from .. import db

BIG_NS = ("cloudflare.com", "awsdns", "azure-dns", "googledomains.com", "domaincontrol.com", "registrar-servers.com")


def _scans(limit=400, risky_only=False):
    sql = "SELECT id,url,host,reg_domain,ip,verdict,score,fingerprint,layers,created_at FROM scans"
    if risky_only:
        sql += " WHERE verdict IN ('Dangerous','Suspicious')"
    return db.query(sql + " ORDER BY id DESC LIMIT ?", (limit,))


def graph(limit=150):
    nodes, edges, seen = [], [], set()

    def node(nid, label, group, title=""):
        if nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "label": label[:40], "group": group, "title": title or label})

    for s in _scans(limit):
        L = s["layers"] if isinstance(s["layers"], dict) else {}
        u = f"scan:{s['id']}"
        node(u, f"#{s['id']} {s['host']}", s["verdict"] or "Unknown", s["url"])
        d = f"dom:{s['reg_domain']}"
        node(d, s["reg_domain"] or "?", "domain")
        edges.append({"from": u, "to": d})
        inf = L.get("infra") or {}
        if s["ip"]:
            i = f"ip:{s['ip']}"
            node(i, s["ip"], "ip")
            edges.append({"from": d, "to": i})
            own = (inf.get("ip_owner") or {}).get("network")
            if own:
                n = f"net:{own}"
                node(n, own, "network")
                edges.append({"from": i, "to": n})
        for ns in ((inf.get("dns") or {}).get("ns") or [])[:2]:
            n = f"ns:{ns}"
            node(n, ns, "nameserver")
            edges.append({"from": d, "to": n})
        iss = (inf.get("tls") or {}).get("issuer")
        if iss:
            n = f"ca:{iss}"
            node(n, iss, "certificate")
            edges.append({"from": d, "to": n})
    uniq = {(e["from"], e["to"]) for e in edges}
    return {"nodes": nodes, "edges": [{"from": a, "to": b} for a, b in uniq]}


def campaigns(limit=500):
    scans = _scans(limit, risky_only=True)
    parent = {s["id"]: s["id"] for s in scans}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    reasons = defaultdict(set)
    keys = defaultdict(list)
    for s in scans:
        L = s["layers"] if isinstance(s["layers"], dict) else {}
        if s["ip"]:
            keys[("same IP", s["ip"])].append(s["id"])
        if s["fingerprint"]:
            keys[("same page structure", s["fingerprint"])].append(s["id"])
        ns = tuple(sorted(((L.get("infra") or {}).get("dns") or {}).get("ns") or []))
        if ns and not any(b in n for n in ns for b in BIG_NS):
            keys[("same name servers", ns)].append(s["id"])
    for (why, val), ids in keys.items():
        uniq_domains = {s["reg_domain"] for s in scans if s["id"] in ids}
        if len(ids) < 2 or len(uniq_domains) < 2:          # one site scanned twice is not a campaign
            continue
        for i in ids[1:]:
            parent[find(i)] = find(ids[0])
        for i in ids:
            reasons[i].add(f"{why}: {val if isinstance(val, str) else ', '.join(val)}")
    groups = defaultdict(list)
    for s in scans:
        groups[find(s["id"])].append(s)
    out = []
    for root, members in groups.items():
        doms = sorted({m["reg_domain"] for m in members})
        if len(members) < 2 or len(doms) < 2:
            continue
        why = sorted(set().union(*(reasons[m["id"]] for m in members)))
        out.append({"id": root, "size": len(members), "domains": doms, "reasons": why[:6],
                    "max_score": max(m["score"] or 0 for m in members),
                    "first": min(m["created_at"] for m in members), "last": max(m["created_at"] for m in members),
                    "scans": [{"id": m["id"], "url": m["url"], "verdict": m["verdict"]} for m in members][:30]})
    return sorted(out, key=lambda c: (-c["size"], -c["max_score"]))
