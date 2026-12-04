import type { Comparison } from "../lib/api";

/**
 * Two messages side by side, line by line. Content is shown as text only.
 */
export function DiffView({ comparison }: { comparison: Comparison }) {
  const notes = [
    `${comparison.changed} changed`,
    `${comparison.removed} removed`,
    `${comparison.added} added`,
    `${comparison.left_size} and ${comparison.right_size} bytes`,
  ];
  if (comparison.cut) notes.push("only the first MiB of each compared");
  if (comparison.redacted_headers > 0) {
    notes.push(`${comparison.redacted_headers} header(s) redacted on both sides`);
  }
  return (
    <div className="diff">
      <p className="muted small pad">
        {comparison.identical ? "The messages are identical." : notes.join(", ")}
      </p>
      <table className="diff-table mono">
        <tbody>
          {comparison.rows.map((row, i) => (
            <tr key={i} className={row.kind}>
              <td className="no">{row.left?.number ?? ""}</td>
              <td className="side">{row.left?.text ?? ""}</td>
              <td className="no">{row.right?.number ?? ""}</td>
              <td className="side">{row.right?.text ?? ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
