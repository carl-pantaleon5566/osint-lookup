import asyncio
import os
import re
from typing import Any, Dict, List

import httpx
import phonenumbers
from ddgs import DDGS
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from phonenumbers import PhoneNumberType, carrier, geocoder, number_type
from pydantic import BaseModel

app = FastAPI(title="OSINT Lookup Aggregator")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")


class LookupRequest(BaseModel):
    query: str
    default_region: str = "PH"


def _line_type_label(num_type: int) -> str:
    mapping = {
        PhoneNumberType.MOBILE: "Mobile",
        PhoneNumberType.FIXED_LINE: "Landline",
        PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line / Mobile",
        PhoneNumberType.VOIP: "VoIP",
        PhoneNumberType.TOLL_FREE: "Toll-Free",
        PhoneNumberType.PREMIUM_RATE: "Premium Rate",
    }
    return mapping.get(num_type, "Unknown")


def _search_web_footprints(queries: List[str], max_results: int = 5) -> List[Dict[str, str]]:
    findings = []
    seen_urls = set()
    try:
        with DDGS() as ddgs:
            for q in queries:
                for r in ddgs.text(q, max_results=max_results):
                    url = r.get("href", "")
                    if url and url not in seen_urls:
                        seen_urls.add(url)
                        findings.append({
                            "title": r.get("title", ""),
                            "url": url,
                            "snippet": r.get("body", ""),
                        })
    except Exception as e:
        findings.append({
            "title": "Search Notice",
            "url": "",
            "snippet": f"Search rate-limited or unavailable: {e}",
        })
    return findings[:10]


async def _check_hibp_breaches(account: str) -> List[Dict[str, Any]]:
    if not HIBP_API_KEY:
        return [{"note": "Set HIBP_API_KEY env var to enable live breach checks."}]
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{account}"
    headers = {"hibp-api-key": HIBP_API_KEY, "user-agent": "OSINT-Aggregator-Prototype"}
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(url, headers=headers)
        if resp.status_code == 200:
            return resp.json()
        return []


async def _run_holehe_email(email: str) -> List[str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            "holehe", email, "--only-used", "--no-color", "--no-clear",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
        lines = stdout.decode("utf-8", errors="ignore").splitlines()
        platforms = []
        for line in lines:
            if "[+]" in line:
                clean = line.replace("[+]", "").strip()
                if clean and "Email used" not in clean:
                    platforms.append(clean)
        return platforms
    except Exception as e:
        return [f"Holehe check skipped/timed out: {str(e)}"]


@app.get("/")
async def serve_ui():
    return FileResponse("index.html")


@app.post("/api/lookup/phone")
async def lookup_phone(req: LookupRequest):
    try:
        parsed = phonenumbers.parse(req.query, req.default_region.upper())
    except phonenumbers.NumberParseException as e:
        raise HTTPException(status_code=400, detail=f"Invalid phone number: {e}")

    is_valid = phonenumbers.is_valid_number(parsed)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    country = geocoder.description_for_number(parsed, "en") or "Unknown"
    orig_carrier = carrier.name_for_number(parsed, "en") or "Unknown / Ported"
    l_type = _line_type_label(number_type(parsed))

    digits_national = re.sub(r"\D", "", national)
    dorks = [
        f'"{e164}"',
        f'"{digits_national}"',
        f'"{digits_national}" (facebook OR linkedin OR instagram OR viber OR telegram OR scam OR caller)',
    ]

    loop = asyncio.get_running_loop()
    web_task = loop.run_in_executor(None, _search_web_footprints, dorks, 4)
    breach_task = _check_hibp_breaches(e164.lstrip("+"))

    web_mentions, breaches = await asyncio.gather(web_task, breach_task)

    return {
        "target": e164,
        "valid": is_valid,
        "metadata": {
            "e164": e164,
            "national_format": national,
            "country_or_region": country,
            "original_carrier": orig_carrier,
            "line_type": l_type,
        },
        "web_and_social_footprints": web_mentions,
        "breaches": breaches,
    }


@app.post("/api/lookup/email")
async def lookup_email(req: LookupRequest):
    email = req.query.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Invalid email address.")

    loop = asyncio.get_running_loop()
    holehe_task = _run_holehe_email(email)
    web_task = loop.run_in_executor(None, _search_web_footprints, [f'"{email}"'], 5)
    breach_task = _check_hibp_breaches(email)

    registered_sites, web_mentions, breaches = await asyncio.gather(
        holehe_task, web_task, breach_task
    )

    return {
        "target": email,
        "registered_accounts": registered_sites,
        "web_and_social_footprints": web_mentions,
        "breaches": breaches,
    }


@app.post("/api/lookup/vin")
async def lookup_vin(req: LookupRequest):
    vin = re.sub(r"[^A-Za-z0-9]", "", req.query).upper()
    if len(vin) != 17:
        raise HTTPException(status_code=400, detail="VIN must be exactly 17 alphanumeric characters.")

    url = f"https://vpic.nhtsa.dot.gov/api/vehicles/decodevinvalues/{vin}?format=json"
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(url)
        data = resp.json()

    raw = data.get("Results", [{}])[0]
    filtered = {
        k: v for k, v in raw.items()
        if v and v not in ("", "Not Applicable", "0") and k in {
            "Make", "Model", "ModelYear", "BodyClass", "DriveType",
            "EngineCylinders", "DisplacementL", "FuelTypePrimary",
            "PlantCity", "PlantCountry", "Manufacturer", "VehicleType", "ErrorText"
        }
    }

    return {
        "target": vin,
        "vehicle_specs": filtered,
    }


@app.post("/api/lookup/name")
async def lookup_name(req: LookupRequest):
    name = req.query.strip()
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Enter a full name.")

    dorks = [
        f'"{name}" site:linkedin.com',
        f'"{name}" site:facebook.com OR site:instagram.com',
        f'"{name}"',
    ]
    loop = asyncio.get_running_loop()
    web_mentions = await loop.run_in_executor(None, _search_web_footprints, dorks, 4)

    return {
        "target": name,
        "public_profiles_and_mentions": web_mentions,
    }
