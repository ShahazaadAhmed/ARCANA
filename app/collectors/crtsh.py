import httpx

HEADERS = {"User-Agent": "ARCANA-OSINT/1.0"}


async def _from_crtsh(client: httpx.AsyncClient, domain: str) -> set[str]:
    resp = await client.get(
        "https://crt.sh",
        params={"q": f"%.{domain}", "output": "json"},
    )
    resp.raise_for_status()
    entries = resp.json()

    found = set()
    for item in entries:
        for name in item.get("name_value", "").splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean.endswith(domain) and "@" not in clean:
                found.add(clean)
    return found


async def _from_certspotter(client: httpx.AsyncClient, domain: str) -> set[str]:
    resp = await client.get(
        "https://api.certspotter.com/v1/issuances",
        params={
            "domain": domain,
            "include_subdomains": "true",
            "expand": "dns_names",
        },
    )
    resp.raise_for_status()
    entries = resp.json()

    found = set()
    for item in entries:
        for name in item.get("dns_names", []):
            clean = name.strip().lower().lstrip("*.")
            if clean.endswith(domain) and "@" not in clean:
                found.add(clean)
    return found


async def fetch_subdomains(domain: str) -> list[str]:
    async with httpx.AsyncClient(timeout=15.0, headers=HEADERS, follow_redirects=True) as client:
        for source in (_from_crtsh, _from_certspotter):
            try:
                found = await source(client, domain)
                if found:
                    return sorted(found)
            except Exception:
                continue
    return []
