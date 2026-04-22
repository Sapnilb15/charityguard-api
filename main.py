import os
import re
import asyncio
import urllib.parse
from datetime import datetime, timezone
from typing import Optional

import httpx
import whois
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from ml_scam import load_model, ml_scam_score as _ml_score


app = FastAPI(title="Charity Verifier API")

@app.on_event("startup")
async def startup_event():
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, load_model)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Aliases ────────────────────────────────────────────────────────────────
CHARITY_ALIASES = {
    "unicef usa": "United States Fund for UNICEF",
    "unicefusa": "United States Fund for UNICEF",
    "unicef": "United States Fund for UNICEF",
    "msf": "Doctors Without Borders",
    "wwf": "World Wildlife Fund",
    "aclu": "American Civil Liberties Union",
    "planned parenthood": "Planned Parenthood Federation of America",
    "habitat for humanity": "Habitat for Humanity International",
    "salvation army": "The Salvation Army",
    "st jude": "St Jude Children Research Hospital",
    "feeding america": "Feeding America",
    "red cross": "American Red Cross",
    "redcross": "American Red Cross",
    "american red cross": "American Red Cross",
}

# ─── Domain → known EIN map (bypass fuzzy search for major orgs) ─────────────
KNOWN_EINS = {
    "redcross.org": "530196605",
    "unicef.org": "131760110",
    "unicefusa.org": "131760110",
    "doctorswithoutborders.org": "133433452",
    "msf.org": "133433452",
    "wwf.org": "520781390",
    "worldwildlife.org": "520781390",
    "feedingamerica.org": "363673599",
    "salvationarmyusa.org": "580660607",
    "stjude.org": "620646012",
    "habitatforhumanity.org": "910914868",
    "habitat.org": "910914868",
    "aclu.org": "060533397",
    "plannedparenthood.org": "131644147",
}

# ─── Platform vs personal campaign detection ────────────────────────────────
CAMPAIGN_URL_PATTERNS = [
    r'gofundme\.com/f/',
    r'kickstarter\.com/projects/',
    r'indiegogo\.com/projects/',
    r'justgiving\.com/crowdfunding/',
]

PLATFORM_DOMAINS = [
    'gofundme.com', 'kickstarter.com', 'indiegogo.com',
    'justgiving.com', 'donorschoose.org', 'globalgiving.org',
]

# ─── Scam patterns ──────────────────────────────────────────────────────────
SCAM_PATTERNS = [
    (r'\bcash only\b', "Requests cash only — major red flag"),
    (r'\bwire transfer\b', "Requests wire transfer — common scam method"),
    (r'\bgift card\b', "Requests gift cards — classic scam tactic"),
    (r'\burgent(ly)?\b', "Uses urgency pressure language"),
    (r'\bact now\b', "Uses high-pressure 'act now' language"),
    (r'\bguaranteed\b', "Uses 'guaranteed' — legitimate charities don't guarantee outcomes"),
    (r'\b100%\s+of\s+(your\s+)?(donation|proceeds)\b', "Claims 100% goes to cause — rarely true"),
    (r'\bno overhead\b', "Claims zero overhead — not credible for any real organization"),
    (r'\bvenmo\b|\bzelle\b|\bcashapp\b|\bcash app\b', "Requests payment via peer-to-peer apps"),
    (r'\bcrypto(currency)?\b|\bbitcoin\b|\bethereum\b', "Requests cryptocurrency donations — high scam risk"),
    (r'\bonly\s+today\b|\bthis\s+week\s+only\b', "Artificial deadline pressure"),
    (r'\bverified\b.{0,30}\bcharity\b|\bofficial\b.{0,30}\bfund\b', "Unverified 'official' or 'verified' claims"),
    (r'\bhelp the (children|kids|victims|survivors)\b', "Generic emotional appeal without specifics"),
    (r'\bsend money\b|\bsend funds\b', "Asks to 'send money' rather than donate through a platform"),
]

DISASTER_KEYWORDS = [
    "hurricane", "earthquake", "flood", "tsunami", "wildfire", "tornado",
    "disaster", "relief", "emergency", "crisis", "victims", "survivors",
    "war", "ukraine", "gaza", "conflict", "refugees",
]


# ─── Helpers ────────────────────────────────────────────────────────────────
class SearchRequest(BaseModel):
    query: str
    query_type: str = "name"


def resolve_alias(name: str) -> str:
    return CHARITY_ALIASES.get(name.lower().strip(), name)


def extract_root_domain(url: str) -> str:
    """Return registrable domain, e.g. 'www.redcross.org' → 'redcross.org'."""
    domain = re.sub(r'https?://', '', url).split('/')[0].split('?')[0].lower()
    parts = domain.split('.')
    return '.'.join(parts[-2:]) if len(parts) >= 2 else domain


def extract_domain_keywords(url: str) -> list:
    domain = re.sub(r'https?://(www\.)?', '', url).split('/')[0].split('?')[0]
    base = domain.split('.')[0]
    keywords = [
        base,
        base.replace('-', ' '),
        base.replace('usa', '').strip(),
        base.replace('us', '').strip(),
        base.replace('foundation', '').strip(),
        base.replace('fund', '').strip(),
    ]
    return [k for k in keywords if len(k) > 2]


def is_personal_campaign(url: str) -> bool:
    return any(re.search(p, url.lower()) for p in CAMPAIGN_URL_PATTERNS)


def is_platform_homepage(url: str) -> bool:
    return any(p in url.lower() for p in PLATFORM_DOMAINS) and not is_personal_campaign(url)


def analyze_scam_language(text: str):
    text_lower = text.lower()
    return [msg for pattern, msg in SCAM_PATTERNS if re.search(pattern, text_lower)]


def check_disaster_exploitation(text: str, org_created: Optional[datetime] = None):
    text_lower = text.lower()
    has_disaster = any(kw in text_lower for kw in DISASTER_KEYWORDS)
    if has_disaster and org_created:
        days = (datetime.now() - org_created).days
        if days < 90:
            return True, f"Organization created only {days} days ago but uses disaster/crisis language"
    if has_disaster:
        return True, "Uses disaster/crisis language — verify carefully"
    return False, None


# ─── ProPublica ─────────────────────────────────────────────────────────────
async def search_propublica(name: str) -> list:
    try:
        encoded = urllib.parse.quote(name)
        url = f"https://projects.propublica.org/nonprofits/api/v2/search.json?q={encoded}"
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(url)
            if r.status_code == 200 and r.content:
                return r.json().get("organizations", [])
    except Exception:
        pass
    return []


def _org_to_dict(org: dict) -> dict:
    return {
        "found": True,
        "name": org.get("name", ""),
        "ein": org.get("ein", ""),
        "city": org.get("city", ""),
        "state": org.get("state", ""),
        "ntee_code": org.get("ntee_code", ""),
        "ruling_date": org.get("ruling_date", ""),
        "total_revenue": org.get("income_amount", 0),
        "asset_amount": org.get("asset_amount", 0),
    }


async def fetch_org_by_ein(ein: str) -> dict:
    """Fetch org directly by EIN — most reliable method."""
    try:
        ein_clean = str(ein).replace("-", "")
        url = f"https://projects.propublica.org/nonprofits/api/v2/organizations/{ein_clean}.json"
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(url)
            if r.status_code == 200 and r.content:
                data = r.json()
                org = data.get("organization", {})
                if org:
                    return _org_to_dict(org)
    except Exception:
        pass
    return {"found": False}


async def check_propublica(name: str) -> dict:
    resolved = resolve_alias(name)
    candidates = [resolved]
    if resolved != name:
        candidates.append(name)
    first_word = resolved.split()[0] if resolved.split() else resolved
    if first_word not in candidates and len(first_word) > 3:
        candidates.append(first_word)

    for candidate in candidates:
        orgs = await search_propublica(candidate)
        if orgs:
            return _org_to_dict(orgs[0])
    return {"found": False}


async def check_propublica_url(url: str) -> dict:
    """URL lookup: prefer KNOWN_EINS map, then keyword search."""
    root = extract_root_domain(url)

    # 1. Direct EIN lookup for known domains
    if root in KNOWN_EINS:
        result = await fetch_org_by_ein(KNOWN_EINS[root])
        if result.get("found"):
            return result

    # 2. Keyword search fallback
    keywords = extract_domain_keywords(url)
    for kw in keywords:
        resolved = resolve_alias(kw)
        orgs = await search_propublica(resolved)
        if not orgs and resolved != kw:
            orgs = await search_propublica(kw)
        if orgs:
            # Filter: only accept if domain keyword matches org name loosely
            kw_lower = kw.lower().replace('-', ' ')
            for org in orgs:
                org_name_lower = org.get("name", "").lower()
                if any(part in org_name_lower for part in kw_lower.split() if len(part) > 3):
                    return _org_to_dict(org)
            # If no good match, skip to avoid "Redcrows" type mismatches
    return {"found": False}


# ─── Form 990 ────────────────────────────────────────────────────────────────
async def get_form990(ein: str) -> dict:
    try:
        ein_clean = str(ein).replace("-", "")
        url = f"https://projects.propublica.org/nonprofits/api/v2/organizations/{ein_clean}.json"
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(url)
            if r.status_code == 200 and r.content:
                data = r.json()
                org = data.get("organization", {})
                filings = data.get("filings_with_data", [])
                program_pct = None
                if filings:
                    latest = filings[0]
                    total_exp = latest.get("totexpns", 0) or 0
                    prog_exp = latest.get("progsvceexpns", 0) or 0
                    if total_exp > 0:
                        program_pct = round((prog_exp / total_exp) * 100, 1)
                return {
                    "found": True,
                    "program_expense_pct": program_pct,
                    "overhead_pct": round(100 - program_pct, 1) if program_pct is not None else None,
                    "filings_count": len(filings),
                    "latest_year": filings[0].get("tax_prd_yr") if filings else None,
                    "total_revenue": org.get("income_amount", 0),
                    "asset_amount": org.get("asset_amount", 0),
                }
    except Exception as e:
        return {"found": False, "error": str(e)}
    return {"found": False}


# ─── Domain / WHOIS ──────────────────────────────────────────────────────────
async def check_domain(url: str) -> dict:
    try:
        domain = re.sub(r'https?://', '', url).split('/')[0].split('?')[0]
        loop = asyncio.get_event_loop()
        w = await loop.run_in_executor(None, whois.whois, domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        age_days = None
        age_flag = None
        if creation_date:
            now = datetime.now(timezone.utc) if creation_date.tzinfo else datetime.now()
            age_days = (now - creation_date).days
            if age_days < 90:
                age_flag = f"Domain is only {age_days} days old — very new, high risk"
            elif age_days < 365:
                age_flag = f"Domain is only {age_days} days old — relatively new"
        return {
            "domain": domain,
            "creation_date": str(creation_date) if creation_date else None,
            "age_days": age_days,
            "age_flag": age_flag,
            "registrar": w.registrar if hasattr(w, 'registrar') else None,
        }
    except Exception as e:
        return {"domain": url, "error": str(e)}


# ─── Trust Score ─────────────────────────────────────────────────────────────
def calculate_trust_score(propublica, form990, scam_flags, domain, disaster_flag, personal_campaign=False):
    score = 100
    reasons = []
    positives = []

    if not propublica.get("found"):
        if personal_campaign:
            # Personal fundraisers aren't in IRS DB — small penalty only
            score -= 10
            reasons.append("Personal fundraiser — not a registered nonprofit (expected for GoFundMe etc.)")
        else:
            score -= 40
            reasons.append("Not found in IRS tax-exempt database")
    else:
        positives.append(f"Registered 501(c)(3) with IRS — EIN: {propublica.get('ein', 'N/A')}")
        if propublica.get("ruling_date"):
            positives.append(f"IRS ruling date: {propublica.get('ruling_date')}")

    if form990.get("found"):
        prog_pct = form990.get("program_expense_pct")
        if prog_pct is not None:
            if prog_pct >= 75:
                positives.append(f"{prog_pct}% of expenses go to programs — excellent")
            elif prog_pct >= 60:
                positives.append(f"{prog_pct}% of expenses go to programs — acceptable")
            elif prog_pct >= 40:
                score -= 10
                reasons.append(f"Only {prog_pct}% of expenses go to programs — below average")
            else:
                score -= 25
                reasons.append(f"Only {prog_pct}% of expenses go to programs — very concerning")
        filings = form990.get("filings_count", 0)
        if filings == 0:
            score -= 15
            reasons.append("No Form 990 filings found — no financial transparency")
        else:
            positives.append(f"{filings} years of Form 990 filings on record")
    elif propublica.get("found") and not form990.get("found"):
        # Found in IRS but no 990 data — don't penalise, just note
        reasons.append("No Form 990 data available — financial transparency unverified")

    scam_deduction = min(len(scam_flags) * 8, 40)
    score -= scam_deduction
    if scam_flags:
        reasons.extend(scam_flags)

    if domain.get("age_flag"):
        score -= 20 if domain.get("age_days", 999) < 90 else 8
        reasons.append(domain["age_flag"])
    elif domain.get("age_days") and domain["age_days"] > 365:
        positives.append(f"Domain established {domain['age_days'] // 365}+ years ago")

    if disaster_flag:
        score -= 10
        reasons.append("Uses disaster/crisis language — verify the organization carefully")

    score = max(0, min(100, score))
    if score >= 75:
        verdict, color = "TRUSTWORTHY", "green"
    elif score >= 50:
        verdict, color = "VERIFY FURTHER", "yellow"
    else:
        verdict, color = "LIKELY SCAM", "red"

    return score, verdict, color, reasons, positives


# ─── Routes ──────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")


@app.get("/")
async def root():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.post("/verify")
async def verify_charity(req: SearchRequest):
    result = {
        "query": req.query,
        "query_type": req.query_type,
        "irs_check": {},
        "financial_health": {},
        "scam_language": [],
        "domain_check": {},
        "disaster_flag": False,
        "disaster_message": None,
        "trust_score": 0,
        "verdict": "",
        "verdict_color": "",
        "red_flags": [],
        "positives": [],
    }

    propublica = {}
    personal_campaign = False

    if req.query_type == "name":
        propublica = await check_propublica(req.query)
        result["irs_check"] = propublica
        if propublica.get("ein"):
            result["financial_health"] = await get_form990(propublica["ein"])
        else:
            result["financial_health"] = {"found": False}

    elif req.query_type == "url":
        domain = await check_domain(req.query)
        result["domain_check"] = domain

        if is_personal_campaign(req.query):
            personal_campaign = True
            result["irs_check"] = {
                "found": False,
                "note": "Personal fundraiser — individual campaigns are not registered nonprofits",
                "is_personal_campaign": True,
            }
            result["financial_health"] = {"found": False}
        elif is_platform_homepage(req.query):
            result["irs_check"] = {
                "found": False,
                "note": "Fundraising platform homepage — not a charity itself",
                "is_platform": True,
            }
            result["financial_health"] = {"found": False}
        else:
            propublica = await check_propublica_url(req.query)
            result["irs_check"] = propublica
            if propublica.get("ein"):
                result["financial_health"] = await get_form990(propublica["ein"])
            else:
                result["financial_health"] = {"found": False}

    elif req.query_type == "text":
        result["irs_check"] = {"found": False, "note": "Text analysis only"}
        result["financial_health"] = {"found": False}
        lines = req.query.strip().split('\n')
        if lines:
            propublica = await check_propublica(lines[0][:60])
            if propublica.get("found"):
                result["irs_check"] = propublica
                result["financial_health"] = await get_form990(propublica["ein"])

    # Scam language: skip for plain name queries
    if req.query_type == "name":
        scam_flags = []
        result["scam_language"] = []
        disaster, disaster_msg = False, None
    else:
        scam_flags = analyze_scam_language(req.query)
        result["scam_language"] = scam_flags
        disaster, disaster_msg = check_disaster_exploitation(req.query)

    result["disaster_flag"] = disaster
    result["disaster_message"] = disaster_msg

    score, verdict, color, red_flags, positives = calculate_trust_score(
        result["irs_check"],
        result["financial_health"],
        scam_flags,
        result.get("domain_check", {}),
        disaster,
        personal_campaign=personal_campaign,
    )
    result["trust_score"] = score
    result["verdict"] = verdict
    result["verdict_color"] = color
    result["red_flags"] = red_flags
    result["positives"] = positives
    result["ml_scam"] = _ml_score(req.query)
    return result


@app.get("/search")
async def search_charity(q: str):
    return await check_propublica(q)


@app.get("/autocomplete")
async def autocomplete(q: str):
    if not q or len(q.strip()) < 2:
        return {"results": []}
    try:
        resolved = resolve_alias(q.lower().strip())
        search_term = resolved if resolved != q else q
        encoded = urllib.parse.quote(search_term)
        url = f"https://projects.propublica.org/nonprofits/api/v2/search.json?q={encoded}"
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(url)
            if r.status_code == 200 and r.content:
                orgs = r.json().get("organizations", [])
                return {
                    "results": [
                        {
                            "name": o.get("name", ""),
                            "city": o.get("city", ""),
                            "state": o.get("state", ""),
                            "ein": o.get("ein", ""),
                            "ntee_code": o.get("ntee_code", ""),
                        }
                        for o in orgs[:8]
                    ]
                }
    except Exception as e:
        return {"results": [], "error": str(e)}
    return {"results": []}


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")