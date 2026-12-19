import httpx


async def fetch_subdomains(domain: str) -> list[str]:
    url = f"https://crt.sh%.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            entries = resp.json()
    except Exception:
        return []

    found = set()
    for item in entries:
        for name in item.get("name_value", "").splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean.endswith(domain) and "@" not in clean:
                found.add(clean)
    return sorted(found)
