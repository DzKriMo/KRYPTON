// Helpers for editing raw HTTP messages in a text area.

/** Turns CRLF into LF, the form text areas always report. */
export const toLf = (text: string): string => text.replace(/\r\n/g, "\n");

/**
 * Text areas turn every line break into a bare LF. Put the original's
 * style back: all CRLF if the original used CRLF throughout, otherwise
 * CRLF in the head only (which HTTP requires) and the body as typed.
 */
export function restoreLineEndings(original: string, edited: string): string {
  const lf = toLf(edited);
  const allCrlf = !/(^|[^\r])\n/.test(original);
  if (allCrlf) return lf.replace(/\n/g, "\r\n");
  const headEnd = lf.indexOf("\n\n");
  if (headEnd < 0) return lf.replace(/\n/g, "\r\n");
  return lf.slice(0, headEnd + 2).replace(/\n/g, "\r\n") + lf.slice(headEnd + 2);
}
