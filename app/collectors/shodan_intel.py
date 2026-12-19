import httpx


async def fetch_host_intel(ip: str | None) -> dict:
    if not ip:
        return {"ports": [], "vulns": [], "tags": []}

    url = f"https://shodan.io{ip}"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return {"ports": [], "vulns": [], "tags": []}
            data = resp.json()
            return {
                "ports": data.get("ports", []),
                "vulns": data.get("vulns", []),
                "tags": data.get("tags", []),
            }
    except Exception:
        return {"ports": [], "vulns": [], "tags": []}
