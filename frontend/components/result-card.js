const ResultCard = ({ result }) => {
  if (!result) return null;

  const score = Number.isFinite(result.risk_score) ? result.risk_score : 0;
  const normalizedScore = Math.max(0, Math.min(100, score));
  const confidenceScore = Number.isFinite(result.confidence)
    ? Math.max(0, Math.min(100, result.confidence))
    : Math.min(100, normalizedScore + 10);

  const getRiskLevel = (riskScore) => {
    if (riskScore <= 20) return "SAFE";
    if (riskScore <= 50) return "MEDIUM";
    if (riskScore <= 80) return "HIGH";
    return "CRITICAL";
  };

  const toSignalTitle = (signal) =>
    String(signal || "")
      .replace(/[_-]+/g, " ")
      .replace(/\b\w/g, (ch) => ch.toUpperCase())
      .trim();

  const SIGNAL_EXPLANATIONS = {
    urgent_language: {
      title: "Urgency Language",
      description: "The message pressures the user to act quickly.",
    },
    financial_bait: {
      title: "Financial Bait",
      description: "The message promises money or rewards.",
    },
    clickable_link: {
      title: "Suspicious Link",
      description:
        "The message contains a clickable link that may lead to phishing.",
    },
    unsolicited_message: {
      title: "Unsolicited Message",
      description: "The sender is unknown.",
    },
  };

  const level = getRiskLevel(normalizedScore);
  const levelClassMap = {
    SAFE: "risk-safe",
    MEDIUM: "risk-medium",
    HIGH: "risk-high",
    CRITICAL: "risk-critical",
  };

  const signals = Array.isArray(result.signals) ? result.signals : [];
  const pipeline = Array.isArray(result.agent_pipeline) ? result.agent_pipeline : [];

  const scamIntelligence = result.scam_intelligence || {};
  const target = String(scamIntelligence.target || "unknown");
  const attackMethod = String(scamIntelligence.attack_method || "unknown");
  const intelligenceThreatLevel = String(
    scamIntelligence.threat_level || level
  ).toUpperCase();

  const patternMatch = result.pattern_match || {
    similar_scam_detected: false,
    previous_occurrences: 0,
  };

  const formatLabel = (value) =>
    String(value || "unknown")
      .replace(/[_-]+/g, " ")
      .replace(/\b\w/g, (ch) => ch.toUpperCase());

  return (
    <div className="hero result">
      <h2>Analysis Result</h2>
      <p>
        <strong>Scam Type:</strong> {result.scam_type}
      </p>

      <div className="risk-meter">
        <div className="risk-head">
          <span>Risk Level: {level}</span>
          <span>{normalizedScore}%</span>
        </div>
        <div className="risk-track">
          <div
            className={`risk-fill ${levelClassMap[level]}`}
            style={{ width: `${normalizedScore}%` }}
          />
        </div>
      </div>

      <p>
        <strong>AI Confidence:</strong> {confidenceScore}%
      </p>

      <p>
        <strong>Explanation:</strong> {result.explanation}
      </p>

      <div>
        <strong>Why this message may be suspicious</strong>
        <div className="signal-list">
          {signals.length === 0 ? (
            <div className="signal-card">
              <p className="signal-title">No major suspicious indicators detected</p>
              <p className="signal-desc">
                The analysis did not find strong scam markers in this content.
              </p>
            </div>
          ) : (
            signals.map((signal) => {
              const normalizedSignal = String(signal || "").toLowerCase();
              const mapped = SIGNAL_EXPLANATIONS[normalizedSignal];
              const title = mapped ? mapped.title : toSignalTitle(signal);
              const description = mapped ? mapped.description : String(signal);

              return (
                <div className="signal-card" key={signal}>
                  <p className="signal-title">{title}</p>
                  <p className="signal-desc">{description}</p>
                </div>
              );
            })
          )}
        </div>
      </div>

      <div style={{ marginTop: "14px" }}>
        <strong>AI Agent Pipeline</strong>
        {pipeline.length > 0 ? (
          <div className="signal-list">
            {pipeline.map((step) => (
              <div className="signal-card" key={step}>
                <p className="signal-title">✓ {step}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="signal-desc">Pipeline details are not available for this run.</p>
        )}
      </div>

      <div style={{ marginTop: "14px" }}>
        <strong>Scam Intelligence</strong>
        <div className="signal-list">
          <div className="signal-card">
            <p className="signal-title">Target: {formatLabel(target)}</p>
            <p className="signal-title">Attack Method: {formatLabel(attackMethod)}</p>
            <p className="signal-title">Threat Level: {formatLabel(intelligenceThreatLevel)}</p>
          </div>
        </div>
      </div>

      <div style={{ marginTop: "14px" }}>
        <strong>Pattern Detection</strong>
        <div className="signal-list">
          <div className="signal-card">
            {patternMatch.similar_scam_detected ? (
              <>
                <p className="signal-title">⚠ Similar scam pattern detected</p>
                <p className="signal-desc">
                  Seen {Math.max(0, Number(patternMatch.previous_occurrences) || 0)} times previously.
                </p>
              </>
            ) : (
              <>
                <p className="signal-title">No repeated scam pattern detected</p>
                <p className="signal-desc">No close match was found in stored scam memory.</p>
              </>
            )}
          </div>
        </div>
      </div>

      <div style={{ marginTop: "12px" }}>
        <strong>Recommended Action:</strong>
        <ul>
          {(result.recommended_action || []).map((step, idx) => (
            <li key={`${idx}-${step}`}>{step}</li>
          ))}
        </ul>
      </div>
    </div>
  );
};

window.ResultCard = ResultCard;
