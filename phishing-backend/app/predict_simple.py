import json
import os
import sys
import warnings

import joblib
import numpy as np

warnings.filterwarnings("ignore")

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.append(PROJECT_ROOT)

from app.url_features import extract_rich_signals
from app.utils import analyze_page_content, inspect_ssl_cert, safe_get

MODEL_PATH = os.path.join(PROJECT_ROOT, "model", "model_simple.pkl")
SCALER_PATH = os.path.join(PROJECT_ROOT, "model", "scaler_simple.pkl")
FEATURE_LIST_PATH = os.path.join(PROJECT_ROOT, "model", "feature_list_simple.pkl")

try:
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    feature_list = joblib.load(FEATURE_LIST_PATH)
except Exception as e:
    print(json.dumps({"error": f"Model load failed: {str(e)}"}), flush=True)
    sys.exit(1)


def _build_reasons(signals, deep_info=None):
    """Build human-readable risk & safety signals and a heuristic score adjustment."""
    reasons = []
    heuristic_delta = 0.0
    f = signals["features"]

    if signals["scheme_assumed"]:
        reasons.append({
            "severity": "low",
            "label": "No protocol specified",
            "detail": "Defaulted to HTTPS for analysis; include http:// or https:// for exact results.",
        })
    elif f["NoHttps"] == 1:
        heuristic_delta += 0.15
        reasons.append({
            "severity": "high",
            "label": "Insecure HTTP",
            "detail": "URL uses unencrypted HTTP instead of HTTPS.",
        })
    else:
        reasons.append({
            "severity": "safe",
            "label": "HTTPS protocol",
            "detail": "URL uses encrypted HTTPS.",
        })

    if f["IpAddress"] == 1:
        heuristic_delta += 0.28
        reasons.append({
            "severity": "high",
            "label": "Raw IP address in URL",
            "detail": "Legitimate services rarely serve login pages from raw IPv4 addresses.",
        })

    if f["AtSymbol"] == 1:
        heuristic_delta += 0.25
        reasons.append({
            "severity": "high",
            "label": "'@' symbol in URL",
            "detail": "Can obscure the real destination host before the '@' sign.",
        })

    if f["HttpsInHostname"] == 1:
        heuristic_delta += 0.20
        reasons.append({
            "severity": "high",
            "label": "Deceptive 'https' in hostname",
            "detail": "Hostname embeds 'https' to mimic a secure site.",
        })

    if signals["impersonated_brand"]:
        heuristic_delta += 0.30
        kind = (
            "possible typosquatting"
            if signals["impersonation_type"] == "typosquatting"
            else "brand name in subdomain/path"
        )
        reasons.append({
            "severity": "high",
            "label": f"Brand impersonation ({signals['impersonated_brand']})",
            "detail": f"Detected {kind} targeting '{signals['impersonated_brand']}'.",
        })

    if signals["is_punycode"] or signals["has_non_ascii"]:
        heuristic_delta += 0.22
        reasons.append({
            "severity": "high",
            "label": "IDN / Punycode homograph risk",
            "detail": "Hostname contains punycode (xn--) or non-ASCII characters.",
        })

    if signals["is_shortener"]:
        heuristic_delta += 0.12
        reasons.append({
            "severity": "medium",
            "label": "URL shortener detected",
            "detail": "Shortened links hide the final destination.",
        })

    if signals["is_suspicious_tld"]:
        heuristic_delta += 0.12
        reasons.append({
            "severity": "medium",
            "label": f"High-risk TLD (.{signals['tld']})",
            "detail": "Top-level domain is frequently abused in phishing campaigns.",
        })

    if f["SubdomainLevel"] >= 3:
        heuristic_delta += 0.10
        reasons.append({
            "severity": "medium",
            "label": "Deep subdomain nesting",
            "detail": f"Hostname has {f['SubdomainLevel']} subdomain levels.",
        })

    if f["UrlLength"] > 75:
        heuristic_delta += 0.08
        reasons.append({
            "severity": "medium",
            "label": "Unusually long URL",
            "detail": f"URL length is {f['UrlLength']} characters.",
        })

    if signals["hostname_entropy"] >= 3.8:
        heuristic_delta += 0.10
        reasons.append({
            "severity": "medium",
            "label": "High hostname randomness",
            "detail": f"Hostname Shannon entropy is {signals['hostname_entropy']}.",
        })

    if f["DoubleSlashInPath"] == 1:
        heuristic_delta += 0.08
        reasons.append({
            "severity": "medium",
            "label": "Double slash in path",
            "detail": "Path contains '//' which is often used in open-redirect tricks.",
        })

    if deep_info:
        ssl_info = deep_info.get("ssl") or {}
        if ssl_info.get("valid"):
            days = ssl_info.get("days_remaining")
            issuer = ssl_info.get("issuer") or "Unknown CA"
            reasons.append({
                "severity": "safe",
                "label": "Valid TLS certificate",
                "detail": f"Issued by {issuer}" + (f" ({days} days left)" if days is not None else ""),
            })
        elif ssl_info.get("error"):
            heuristic_delta += 0.15
            reasons.append({
                "severity": "high",
                "label": "TLS/SSL check failed",
                "detail": ssl_info["error"],
            })

        fetch_info = deep_info.get("fetch") or {}
        if fetch_info.get("redirect_count", 0) >= 3:
            heuristic_delta += 0.10
            reasons.append({
                "severity": "medium",
                "label": "Multiple redirects",
                "detail": f"URL redirected {fetch_info['redirect_count']} times to {fetch_info.get('final_url')}.",
            })

        page_info = deep_info.get("page") or {}
        if page_info.get("external_form_action"):
            heuristic_delta += 0.30
            reasons.append({
                "severity": "high",
                "label": "External form submission",
                "detail": "Page submits form data to a different registered domain.",
            })
        if page_info.get("hidden_iframes", 0) > 0:
            heuristic_delta += 0.15
            reasons.append({
                "severity": "high",
                "label": "Hidden iframe detected",
                "detail": f"Found {page_info['hidden_iframes']} hidden iframe(s) in page HTML.",
            })
        if page_info.get("has_password_field") and f["NoHttps"] == 1:
            heuristic_delta += 0.25
            reasons.append({
                "severity": "high",
                "label": "Password field over HTTP",
                "detail": "Login form served without encryption.",
            })

    return reasons, heuristic_delta


def predict_simple(url, deep_scan=False):
    signals = extract_rich_signals(url)
    vector = signals["vector"]

    if len(vector) != len(feature_list):
        raise ValueError(
            f"Feature mismatch: expected {len(feature_list)}, got {len(vector)}"
        )

    X = np.array(vector).reshape(1, -1)
    X_scaled = scaler.transform(X)

    probs = model.predict_proba(X_scaled)[0]
    classes = list(getattr(model, "classes_", [0, 1]))
    phish_idx = classes.index(1) if 1 in classes else 1
    ml_phish_prob = float(probs[phish_idx])

    deep_info = None
    if deep_scan:
        fetch_res = safe_get(signals["normalized_url"])
        ssl_res = inspect_ssl_cert(signals["hostname"])
        page_res = analyze_page_content(fetch_res["final_url"], fetch_res["html_text"])
        deep_info = {
            "fetch": {
                "status_code": fetch_res["status_code"],
                "final_url": fetch_res["final_url"],
                "redirect_count": fetch_res["redirect_count"],
                "error": fetch_res["error"],
            },
            "ssl": ssl_res,
            "page": page_res,
        }

    reasons, heuristic_delta = _build_reasons(signals, deep_info)

    # Combine ML phishing probability with heuristic & deep-scan signals
    combined_risk = min(1.0, max(0.0, 0.70 * ml_phish_prob + 0.30 * min(1.0, heuristic_delta)))
    if heuristic_delta >= 0.40:
        combined_risk = max(combined_risk, 0.75)

    if combined_risk >= 0.65:
        result_label = "Phishing"
        risk_tier = "High Risk"
    elif combined_risk >= 0.38:
        result_label = "Suspicious"
        risk_tier = "Suspicious"
    else:
        result_label = "Legit"
        risk_tier = "Safe"

    confidence = combined_risk if result_label != "Legit" else (1.0 - combined_risk)

    response = {
        "mode": "deep" if deep_scan else "simple",
        "url": url,
        "normalized_url": signals["normalized_url"],
        "result": result_label,
        "risk_tier": risk_tier,
        "risk_score": round(combined_risk * 100, 2),
        "probability": float(confidence),
        "ml_phishing_probability": round(ml_phish_prob, 4),
        "reasons": reasons,
        "domain_info": {
            "hostname": signals["hostname"],
            "registered_domain": signals["registered_domain"],
            "hostname_entropy": signals["hostname_entropy"],
        },
    }

    if deep_info:
        response["deep_scan"] = deep_info

    return response


def run_worker():
    """Persistent stdin/stdout JSON-lines worker to avoid Python cold-start overhead."""
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req_id = None
        try:
            payload = json.loads(line)
            req_id = payload.get("id")
            url = payload.get("url", "")
            deep_scan = bool(payload.get("deep_scan", False))
            if not url or not isinstance(url, str):
                raise ValueError("No URL provided")
            res = predict_simple(url, deep_scan=deep_scan)
            res["id"] = req_id
            print(json.dumps(res), flush=True)
        except Exception as exc:
            print(json.dumps({"id": req_id, "error": str(exc)}), flush=True)


if __name__ == "__main__":
    if "--worker" in sys.argv:
        run_worker()
    else:
        try:
            if len(sys.argv) < 2:
                raise ValueError("No URL provided")
            target_url = sys.argv[1]
            deep = "--deep" in sys.argv
            result = predict_simple(target_url, deep_scan=deep)
            print(json.dumps(result), flush=True)
        except Exception as e:
            print(json.dumps({"error": str(e)}), flush=True)
            sys.exit(1)
