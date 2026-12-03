import React from "react";
import "./ResultCard.css";

export default function ResultCard({ data }) {
  const {
    result,
    risk_tier,
    risk_score,
    probability,
    ml_phishing_probability,
    reasons = [],
    domain_info,
    deep_scan,
    mode,
    cached,
  } = data;

  const statusClass =
    result === "Phishing"
      ? "danger"
      : result === "Suspicious"
      ? "warning"
      : "safe";

  const titleText =
    result === "Phishing"
      ? "Phishing Website"
      : result === "Suspicious"
      ? "Suspicious Website"
      : "Safe Website";

  const displayRisk =
    typeof risk_score === "number"
      ? risk_score
      : result === "Phishing"
      ? probability * 100
      : (1 - probability) * 100;

  return (
    <div className={`result-card ${statusClass}`}>
      <div className="result-header">
        <div>
          <h2>{titleText}</h2>
          <p className="result-meta">
            Tier: <strong>{risk_tier || result}</strong> &middot; Mode:{" "}
            <strong>{mode === "deep" ? "Deep Scan" : "Fast Scan"}</strong>
            {cached ? " · Cached" : ""}
          </p>
        </div>
        <div className="score-badge">
          <span className="score-value">{displayRisk.toFixed(1)}%</span>
          <span className="score-label">Risk Score</span>
        </div>
      </div>

      <div className="risk-bar-track" aria-label="Risk score bar">
        <div
          className={`risk-bar-fill ${statusClass}`}
          style={{ width: `${Math.min(100, Math.max(4, displayRisk))}%` }}
        />
      </div>

      <div className="metrics-row">
        <span>
          Verdict Confidence: <strong>{(probability * 100).toFixed(1)}%</strong>
        </span>
        {typeof ml_phishing_probability === "number" && (
          <span>
            ML Phishing Score:{" "}
            <strong>{(ml_phishing_probability * 100).toFixed(1)}%</strong>
          </span>
        )}
        {domain_info?.hostname && (
          <span>
            Host: <strong>{domain_info.hostname}</strong>
          </span>
        )}
      </div>

      {deep_scan && (
        <div className="deep-scan-box">
          <h4>Live Page &amp; TLS Inspection</h4>
          <div className="deep-grid">
            <div>
              HTTP Status: <strong>{deep_scan.fetch?.status_code ?? "-"}</strong>
            </div>
            <div>
              Redirects: <strong>{deep_scan.fetch?.redirect_count ?? 0}</strong>
            </div>
            <div>
              TLS Cert:{" "}
              <strong>
                {deep_scan.ssl?.valid
                  ? `Valid (${deep_scan.ssl.issuer || "CA"})`
                  : "Invalid / Unavailable"}
              </strong>
            </div>
            {deep_scan.page?.title && (
              <div>
                Page Title: <strong>{deep_scan.page.title}</strong>
              </div>
            )}
          </div>
        </div>
      )}

      {reasons.length > 0 && (
        <div className="reasons-section">
          <h4>Detection Signals</h4>
          <ul className="reasons-list">
            {reasons.map((item, idx) => (
              <li key={`${item.label}-${idx}`} className={`reason-item ${item.severity}`}>
                <span className={`severity-dot ${item.severity}`} />
                <div>
                  <strong>{item.label}</strong>
                  <p>{item.detail}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
