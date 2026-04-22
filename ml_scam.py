import re

CHARITY_RULES = [
    (r"\bcash\s+only\b",                      "Requests cash only"),
    (r"\bwire\s+transfer\b",                  "Requests wire transfer"),
    (r"\bgift\s+cards?\b",                    "Requests gift cards"),
    (r"\bvenmo\b|\bzelle\b|\bcashapp\b",      "Requests peer-to-peer payment"),
    (r"\bcryptocurrency\b|\bbitcoin\b",       "Requests cryptocurrency"),
    (r"\bact\s+now\b|\burgently?\b",          "Uses urgency pressure"),
    (r"\bonly\s+today\b",                     "Artificial deadline"),
    (r"\b100\s*%\s+of\s+(your\s+)?donation", "Claims 100% to cause"),
    (r"\bno\s+overhead\b",                    "Claims zero overhead"),
    (r"\bsend\s+money\b|\bsend\s+cash\b",    "Asks to send money directly"),
    (r"\bguaranteed\b",                       "Uses guaranteed language"),
    (r"\bno\s+questions\s+asked\b",           "No accountability claim"),
]

_model = None
_ML_AVAILABLE = False


def load_model():
    global _model, _ML_AVAILABLE
    try:
        from transformers import pipeline as hf_pipeline
        print("Loading ML model (first run downloads ~268MB)...")
        _model = hf_pipeline(
            "text-classification",
            model="cybersectony/phishing-email-detection-distilbert_v2.4.1",
            truncation=True,
            max_length=512,
        )
        _ML_AVAILABLE = True
        print("✅ ML model loaded")
    except Exception as e:
        _ML_AVAILABLE = False
        print(f"⚠️  ML model unavailable: {e}")
        print("   Fix: pip install transformers torch")


def _rule_score(text):
    t = text.lower()
    triggered = [label for pat, label in CHARITY_RULES if re.search(pat, t)]
    return min(len(triggered) * 12, 80), triggered


def ml_scam_score(text: str) -> dict:
    if not text or len(text.strip()) < 10:
        return {"available": False, "score": None}

    rule_score, triggered = _rule_score(text)
    ml_prob = None

    if _ML_AVAILABLE and _model is not None:
        try:
            result = _model(text[:512])[0]
            lbl    = result["label"].lower()
            conf   = result["score"]
            ml_prob = conf * 100 if any(w in lbl for w in ["phish","spam","scam"]) else (1 - conf) * 100
        except Exception:
            ml_prob = None

    # 70% ML + 30% rules if ML available, else 100% rules
    if ml_prob is not None:
        final = round(0.70 * ml_prob + 0.30 * rule_score, 1)
    else:
        final = round(float(rule_score), 1)

    final = min(100.0, max(0.0, final))

    if final >= 75:   label_str, color = "HIGH RISK",   "red"
    elif final >= 45: label_str, color = "MEDIUM RISK", "yellow"
    else:             label_str, color = "LOW RISK",    "green"

    return {
        "available":       True,
        "score":           final,
        "ml_score":        round(ml_prob, 1) if ml_prob is not None else None,
        "rule_score":      rule_score,
        "label":           label_str,
        "color":           color,
        "triggered_words": triggered,
        "ml_powered":      _ML_AVAILABLE,
    }