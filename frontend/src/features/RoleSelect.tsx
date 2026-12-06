import { useEffect, useState } from "react";
import { api } from "../lib/api";

/** Picks the role to send as; empty means no role. */
export function RoleSelect({ value, onChange }: { value: string | null; onChange: (role: string | null) => void }) {
  const [names, setNames] = useState<string[]>([]);

  useEffect(() => {
    api.roles().then(
      (roles) => setNames(roles.map((r) => r.definition.name)),
      () => setNames([]),
    );
  }, []);

  return (
    <select
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value || null)}
      aria-label="Role"
      title="Send with this role's headers and session"
    >
      <option value="">No role</option>
      {names.map((n) => (
        <option key={n} value={n}>
          As {n}
        </option>
      ))}
      {value && !names.includes(value) && <option value={value}>As {value} (missing)</option>}
    </select>
  );
}
