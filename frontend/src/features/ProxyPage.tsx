import { useEffect, useState, type FormEvent } from "react";
import { api, errorText, type ProxyStatus } from "../lib/api";

export function ProxyPage() {
  const [status, setStatus] = useState<ProxyStatus | null>(null);
  const [listen, setListen] = useState("127.0.0.1:8080");
  const [interceptHttps, setInterceptHttps] = useState(false);
  const [outOfScope, setOutOfScope] = useState(false);
  const [auth, setAuth] = useState("");
  const [upstream, setUpstream] = useState("");
  const [savedUpstream, setSavedUpstream] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => api.proxyStatus().then(setStatus, (e) => setError(errorText(e)));
  useEffect(() => {
    void refresh();
    api.upstreamProxy().then(setSavedUpstream, (e) => setError(errorText(e)));
  }, []);

  const act = async (action: () => Promise<ProxyStatus>) => {
    setBusy(true);
    setError(null);
    try {
      setStatus(await action());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const start = (e: FormEvent) => {
    e.preventDefault();
    void act(() =>
      api.startProxy(listen, interceptHttps, interceptHttps && outOfScope, auth.trim() || null),
    );
  };

  const createCa = async () => {
    setError(null);
    try {
      await api.createCa();
      await refresh();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const hasCa = Boolean(status?.caFingerprint);

  return (
    <section>
      <h2>Proxy</h2>
      {status?.running ? (
        <div className="card">
          <p>
            Listening on <span className="mono">http://{status.address}</span>
          </p>
          <p className="muted">
            {status.interceptFingerprint
              ? `HTTPS is decrypted with CA ${status.interceptFingerprint}.`
              : "HTTPS is tunnelled without inspection."}
          </p>
          <button onClick={() => void act(api.stopProxy)} disabled={busy}>
            Stop proxy
          </button>
        </div>
      ) : (
        <form className="card" onSubmit={start}>
          <label>
            Listen address
            <input
              value={listen}
              onChange={(e) => setListen(e.target.value)}
              spellCheck={false}
              className="mono"
            />
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={interceptHttps}
              disabled={!hasCa}
              onChange={(e) => setInterceptHttps(e.target.checked)}
            />
            Decrypt HTTPS for in-scope hosts
          </label>
          {interceptHttps && (
            <label className="check">
              <input
                type="checkbox"
                checked={outOfScope}
                onChange={(e) => setOutOfScope(e.target.checked)}
              />
              Also decrypt hosts that are out of scope
            </label>
          )}
          <label>
            Require a login (optional)
            <input
              value={auth}
              onChange={(e) => setAuth(e.target.value)}
              placeholder="user:password"
              type="password"
              spellCheck={false}
              className="mono"
            />
          </label>
          <div className="row">
            <button type="submit" disabled={busy}>
              Start proxy
            </button>
          </div>
        </form>
      )}

      <h3>Upstream proxy</h3>
      <form
        className="card"
        onSubmit={(e) => {
          e.preventDefault();
          api.setUpstreamProxy(upstream).then(
            (saved) => {
              setSavedUpstream(saved);
              setUpstream("");
              setError(null);
            },
            (err) => setError(errorText(err)),
          );
        }}
      >
        <p className="small">
          {savedUpstream
            ? `Traffic goes through ${savedUpstream}.`
            : "Traffic goes directly to servers."}{" "}
          <span className="muted">
            Applies to Repeater sends at once and to the proxy the next time it starts.
          </span>
        </p>
        <div className="row">
          <input
            className="mono grow"
            value={upstream}
            onChange={(e) => setUpstream(e.target.value)}
            placeholder="socks5://user:pass@127.0.0.1:1080 or http://host:8080"
            spellCheck={false}
          />
          <button type="submit">{upstream.trim() ? "Save" : "Clear"}</button>
        </div>
      </form>

      <h3>HTTPS certificate authority</h3>
      <div className="card">
        {hasCa ? (
          <>
            <p>
              Certificate: <span className="mono">{status?.caPath}</span>
            </p>
            <p className="mono small">SHA-256 {status?.caFingerprint}</p>
            <p className="muted small">
              To decrypt HTTPS, trust this certificate (never the key next to it) in a browser
              profile used only for testing. Anyone with the key can impersonate any site to a
              client that trusts the certificate.
            </p>
          </>
        ) : (
          <>
            <p>No CA yet. HTTPS can only be tunnelled until one exists.</p>
            <button onClick={createCa}>Create CA</button>
          </>
        )}
      </div>
      {error && <div className="banner error">{error}</div>}
    </section>
  );
}
