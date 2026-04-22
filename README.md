CharityGuard — Charity Verifier
Verify any charity before donating. Checks IRS registration, financial health, scam language, domain age, and disaster exploitation signals.

Setup & Run
bash
cd charity-verifier
chmod +x run.sh
./run.sh
Then open http://localhost:8000 in your browser.

How to Use
By Name — Type a charity name (e.g. "American Red Cross")

By URL — Paste a charity website URL

By Appeal Text — Paste a fundraising email or social media post

What It Checks
Signal	Source
IRS 501(c)(3) Registration	ProPublica Nonprofit Explorer API (free)
Financial Health (% to programs)	IRS Form 990 via ProPublica
Scam Language Detection	15+ NLP pattern rules
Domain Age	WHOIS lookup
Disaster Exploitation	Keyword + creation date analysis
Trust Score
75–100 → ✅ Trustworthy

50–74 → ⚠️ Verify Further

0–49 → 🚨 Likely Scam

Stack
Backend: FastAPI + Python

Data: ProPublica Nonprofit Explorer API (no key required)

Frontend: Vanilla HTML/CSS/JS (no framework)