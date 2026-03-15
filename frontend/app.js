const { useState } = React;

const API_BASE = "http://127.0.0.1:8000";

const App = () => {
  const [message, setMessage] = useState("");
  const [imageFile, setImageFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  const analyze = async () => {
    if (!message.trim()) {
      setError("Please enter a message to analyze.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(`${API_BASE}/analyze-message`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: message }),
      });

      if (!response.ok) {
        throw new Error("Backend returned an error response.");
      }

      const data = await response.json();
      setResult(data);
    } catch (err) {
      setError(err.message || "Failed to analyze message.");
    } finally {
      setLoading(false);
    }
  };

  const analyzeImage = async () => {
    if (!imageFile) {
      setError("Please select a screenshot to analyze.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const formData = new FormData();
      formData.append("file", imageFile);

      const response = await fetch(`${API_BASE}/analyze-image`, {
        method: "POST",
        body: formData,
      });

      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "Backend returned an error response.");
      }

      const data = await response.json();
      setResult(data);
    } catch (err) {
      setError(err.message || "Failed to analyze screenshot.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="shell">
      <section className="hero">
        <h1>NovaGuardian</h1>
        <p className="sub">
          Paste suspicious content and receive scam risk scoring, signals, and safety recommendations.
        </p>

        <textarea
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          placeholder="Example: Your account is suspended. Verify now at https://secure-reset-example.top"
        />
        <div className="action-row">
          <button onClick={analyze} disabled={loading}>
            {loading ? "Analyzing..." : "Analyze Message"}
          </button>
        </div>

        <p className="split-label">OR Upload Screenshot</p>
        <div className="upload-row">
          <input
            type="file"
            accept="image/*"
            onChange={(e) => setImageFile(e.target.files?.[0] || null)}
          />
          <div className="action-row">
            <button onClick={analyzeImage} disabled={loading || !imageFile}>
              {loading ? "Analyzing..." : "Analyze Screenshot"}
            </button>
          </div>
        </div>

        {error ? <p className="error">{error}</p> : null}
      </section>

      <window.ResultCard result={result} />
    </main>
  );
};

ReactDOM.createRoot(document.getElementById("root")).render(<App />);
