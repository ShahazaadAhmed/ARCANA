import httpx

HEADERS = {"User-Agent": "ARCANA-OSINT/1.0"}


async def fetch_host_intel(ip: str | None) -> dict:
    if not ip:
        return {"ports": [], "vulns": [], "tags": []}

    url = f"https://internetdb.shodan.io/{ip}"
    try:
        async with httpx.AsyncClient(timeout=10.0, headers=HEADERS) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return {"ports": [], "vulns": [], "tags": []}
            data = resp.json()
            return {
                "ports": sorted(data.get("ports", [])),
                "vulns": sorted(data.get("vulns", [])),
                "tags": sorted(data.get("tags", [])),
            }
    except Exception:
        return {"ports": [], "vulns": [], "tags": []}
