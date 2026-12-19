import asyncio
import dns.resolver


def _sync_dns(domain: str) -> dict:
    records: dict[str, list[str]] = {"A": [], "MX": [], "TXT": [], "NS": []}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0

    for rtype in records:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = sorted(str(rdata).strip('"') for rdata in answers)
        except Exception:
            records[rtype] = []
    return records


async def fetch_dns_records(domain: str) -> dict:
    return await asyncio.to_thread(_sync_dns, domain)
