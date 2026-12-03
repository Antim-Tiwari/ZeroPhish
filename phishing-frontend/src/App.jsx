import React, { useEffect, useState } from "react";
import ResultCard from "./components/ResultCard";
import "./App.css";

const API_BASE_URL =
  import.meta.env.VITE_API_URL || "https://zerophish-6vma.onrender.com";

const HISTORY_KEY = "zerophish_scan_history";
const MAX_HISTORY = 10;

const SAMPLE_URLS = [
  { label: "GitHub (Safe)", url: "https://github.com" },
  { label: "PayPal Lookalike", url: "http://paypal-secure-login.tk/verify" },
  { label: "Raw IP Login", url: "http://198.51.100.42/auth/login.php" },
];

export default function App() {
  const [mode, setMode] = useState("single"); // "single" | "bulk"
  const [url, setUrl] = useState("");
  const [bulkText, setBulkText] = useState("");
  const [deepScan, setDeepScan] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [bulkResults, setBulkResults] = useState(null);
  const [error, setError] = useState("");
  const [history, setHistory] = useState(() => {
    try {
      const saved = localStorage.getItem(HISTORY_KEY);
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  function addToHistory(item) {
    setHistory((prev) => {
      const filtered = prev.filter((entry) => entry.url !== item.url);
      return [
        {
          url: item.url,
          result: item.result,
          risk_tier: item.risk_tier,
          risk_score: item.risk_score,
          timestamp: new Date().toISOString(),
        },
        ...filtered,
      ].slice(0, MAX_HISTORY);
    });
  }

  async function scanSingleUrl(targetUrl = url) {
    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setError("Please enter a URL");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const res = await fetch(`${API_BASE_URL}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: trimmed, deepScan }),
      });

      const data = await res.json();

      if (!res.ok || data.error) {
        setError(data.error || `Request failed (${res.status})`);
      } else {
        setResult(data);
        addToHistory(data);
      }
    } catch {
      setError("Backend not reachable");
    } finally {
      setLoading(false);
    }
  }

  async function handleBulkScan(e) {
    e.preventDefault();
    const urls = bulkText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    if (urls.length === 0) {
      setError("Please enter at least one URL (one per line)");
      return;
    }
    if (urls.length > 20) {
      setError("Maximum 20 URLs per batch scan");
      return;
    }

    setLoading(true);
    setError("");
    setBulkResults(null);

    try {
      const res = await fetch(`${API_BASE_URL}/predict/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls, deepScan }),
      });

      const data = await res.json();
      if (!res.ok || data.error) {
        setError(data.error || `Batch request failed (${res.status})`);
      } else {
        setBulkResults(data.results || []);
      }
    } catch {
      setError("Backend not reachable");
    } finally {
      setLoading(false);
    }
  }

  function handleSingleSubmit(e) {
    e.preventDefault();
    scanSingleUrl(url);
  }

  function handleSampleClick(sampleUrl) {
    setMode("single");
    setUrl(sampleUrl);
    scanSingleUrl(sampleUrl);
  }

  return (
    <div className="app-container">
      <div className="app-shell">
        <header className="app-header">
          <h1 className="title">ZeroPhish Scanner</h1>
          <p className="subtitle">
            ML + Heuristic URL &amp; Live Page Phishing Detection
          </p>
        </header>

        <div className="mode-tabs" role="tablist">
          <button
            type="button"
            className={`tab-btn ${mode === "single" ? "active" : ""}`}
            onClick={() => {
              setMode("single");
              setError("");
            }}
          >
            Single URL
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === "bulk" ? "active" : ""}`}
            onClick={() => {
              setMode("bulk");
              setError("");
            }}
          >
            Bulk Scan
          </button>
        </div>

        <label className="deep-scan-toggle">
          <input
            type="checkbox"
            checked={deepScan}
            onChange={(e) => setDeepScan(e.target.checked)}
          />
          <span>
            Enable Deep Scan{" "}
            <small>(inspects live TLS certificate, redirects &amp; HTML forms)</small>
          </span>
        </label>

        {mode === "single" ? (
          <>
            <form className="input-block" onSubmit={handleSingleSubmit}>
              <input
                type="text"
                placeholder="Enter website URL (e.g. https://example.com)"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                aria-label="Website URL"
              />
              {url && (
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => {
                    setUrl("");
                    setResult(null);
                    setError("");
                  }}
                >
                  Clear
                </button>
              )}
              <button type="submit" disabled={loading}>
                {loading ? "Scanning..." : "Scan"}
              </button>
            </form>

            <div className="samples-row">
              <span className="samples-label">Try sample:</span>
              {SAMPLE_URLS.map((sample) => (
                <button
                  key={sample.url}
                  type="button"
                  className="sample-chip"
                  disabled={loading}
                  onClick={() => handleSampleClick(sample.url)}
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </>
        ) : (
          <form className="bulk-form" onSubmit={handleBulkScan}>
            <textarea
              rows={5}
              placeholder="Paste up to 20 URLs, one per line..."
              value={bulkText}
              onChange={(e) => setBulkText(e.target.value)}
              aria-label="Bulk URLs"
            />
            <div className="bulk-actions">
              <button type="submit" disabled={loading}>
                {loading ? "Scanning batch..." : "Scan All URLs"}
              </button>
            </div>
          </form>
        )}

        {error && <p className="error">{error}</p>}

        {mode === "single" && result && <ResultCard data={result} />}

        {mode === "bulk" && bulkResults && (
          <div className="bulk-results">
            <h3>Batch Results ({bulkResults.length})</h3>
            <div className="bulk-table-wrap">
              <table className="bulk-table">
                <thead>
                  <tr>
                    <th>URL</th>
                    <th>Status</th>
                    <th>Risk Score</th>
                    <th>Top Signal</th>
                  </tr>
                </thead>
                <tbody>
                  {bulkResults.map((item, idx) => (
                    <tr key={`${item.url}-${idx}`}>
                      <td className="mono-cell">{item.url}</td>
                      <td>
                        {item.error ? (
                          <span className="pill danger">Error</span>
                        ) : (
                          <span
                            className={`pill ${
                              item.result === "Phishing"
                                ? "danger"
                                : item.result === "Suspicious"
                                ? "warning"
                                : "safe"
                            }`}
                          >
                            {item.risk_tier || item.result}
                          </span>
                        )}
                      </td>
                      <td>
                        {item.error
                          ? "-"
                          : `${(item.risk_score ?? item.probability * 100).toFixed(1)}%`}
                      </td>
                      <td>
                        {item.error
                          ? item.error
                          : item.reasons?.[0]?.label || "No anomalies"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {history.length > 0 && (
          <section className="history-section">
            <div className="history-header">
              <h3>Recent Scans</h3>
              <button
                type="button"
                className="text-btn"
                onClick={() => setHistory([])}
              >
                Clear History
              </button>
            </div>
            <ul className="history-list">
              {history.map((item) => (
                <li key={item.url} className="history-item">
                  <button
                    type="button"
                    className="history-link"
                    onClick={() => handleSampleClick(item.url)}
                  >
                    <span className="mono-cell">{item.url}</span>
                    <span
                      className={`pill ${
                        item.result === "Phishing"
                          ? "danger"
                          : item.result === "Suspicious"
                          ? "warning"
                          : "safe"
                      }`}
                    >
                      {item.risk_tier || item.result}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </div>
  );
}
