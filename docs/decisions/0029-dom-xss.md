# 0029: DOM-based cross-site scripting

Status: Accepted

## Context

Some cross-site scripting never reaches the server: a script in the page
reads the address and writes part of it into the page. The scanner
(ADR 0019) only reads responses, so it cannot see this. The benchmark
showed it: DVWA's DOM page was the one cross-site scripting flaw it
missed. Finding it needs the page's own scripts to run, which the
browser crawl (ADR 0027) already does.

Reflection alone is weak evidence in the DOM: a value can be written
into the page as text, which is safe. What proves the flaw is a script
running.

## Decision

1. **`krypton scan --dom` opens captured pages in the headless browser**
   of ADR 0027, with its proxy, scope gate, request budget and role,
   after the active scan. The requests are recorded as coming from the
   scanner. The application exposes it as `Krypton::dom_scan`.
2. **Pages tested**: in-scope GET requests whose captured response is
   HTML, one per path and set of parameter names, that have query
   parameters or whose HTML reads its own address (`location.hash`,
   `location.href`, `location.search`, `document.URL` and the like).
3. **Probes** cover HTML written with `innerHTML` or `document.write`,
   attribute values, an open `<select>`, JavaScript strings, and
   addresses given to `location` or `href`. Each page is opened once per
   probe, with the probe in every query parameter at once, each under a
   name of its own, and then once per probe with it in the fragment and
   the query as captured. Query values are left as a person would type
   them, so a sink that decodes the address sees the probe.
4. **The standard**: each probe calls `__krypton` with its name, a
   function the browser provides through the DevTools protocol. A
   finding is reported only when that call arrives, so the script ran.
   Confidence is certain. Dialogs a page opens are closed so they cannot
   hold it.
5. **Only people start it**, as with the browser crawl; it runs a
   program on the machine. The start and finish are audited.

## Consequences

- DOM cross-site scripting in pages captured with GET is found, with no
  false positives from values written safely.
- Sinks reached only after a click, a timer longer than the wait after
  loading (500 ms), or input other than the address (postMessage,
  storage, `window.name`) are not found.
- A page whose script does not show in its HTML (a single-page
  application's bundle) is only tested when it has query parameters.
- Each page takes one load per probe, so this is much slower than the
  scan itself, and it is off unless asked for.
