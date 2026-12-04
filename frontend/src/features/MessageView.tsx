import type { Message } from "../lib/api";

/**
 * Shows one raw HTTP message as plain text. Content comes from the tested
 * application and is never rendered as HTML.
 */
export function MessageView({ title, message }: { title: string; message: Message | null }) {
  if (!message) {
    return (
      <div className="message">
        <div className="message-head">{title}</div>
        <p className="muted">Nothing recorded.</p>
      </div>
    );
  }
  const notes: string[] = [`${message.size} bytes`];
  if (message.storedTruncated) notes.push("only the first part was stored");
  if (message.displayTruncated) notes.push("cut for display");
  if (message.binary) notes.push("contains binary data");
  if (message.redactedHeaders > 0) notes.push(`${message.redactedHeaders} header(s) redacted`);
  return (
    <div className="message">
      <div className="message-head">
        {title} <span className="muted">({notes.join(", ")})</span>
      </div>
      <pre className="raw">{message.text}</pre>
    </div>
  );
}
