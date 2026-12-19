import asyncio
import whois


def _sync_whois(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        created = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        expires = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        ns = w.name_servers or []
        return {
            "registrar": w.registrar or "Unknown",
            "creation_date": str(created) if created else "Unknown",
            "expiration_date": str(expires) if expires else "Unknown",
            "name_servers": sorted({n.lower() for n in ns}) if isinstance(ns, list) else [str(ns).lower()],
        }
    except Exception as e:
        return {"registrar": f"Lookup failed: {e}", "creation_date": "N/A", "expiration_date": "N/A", "name_servers": []}


async def fetch_whois(domain: str) -> dict:
    return await asyncio.to_thread(_sync_whois, domain)
