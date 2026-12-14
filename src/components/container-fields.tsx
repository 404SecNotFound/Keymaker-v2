import type { inspectKeym2Head } from "@/lib/keym-v2";

export interface ContainerField {
  id: string;
  label: string;
  start: number;
  end: number; // exclusive
}

export function containerFields(head: ReturnType<typeof inspectKeym2Head>, total: number | null) {
  const coreEnd = head.coreBytes.length;
  const fields: ContainerField[] = [
    { id: "core", label: "Core header", start: 0, end: coreEnd },
    { id: "count", label: "Slot count", start: coreEnd, end: coreEnd + 1 },
  ];
  let offset = coreEnd + 1;
  if (head.slotTableMac) {
    fields.push({ id: "mac", label: "Slot-table MAC", start: offset, end: offset + head.slotTableMac.length });
    offset += head.slotTableMac.length;
  }
  head.records.forEach((record, index) => {
    fields.push({ id: `slot-${index}`, label: `Access slot ${index + 1}`, start: offset, end: offset + record.length });
    offset += record.length;
  });
  if (total !== null) fields.push({ id: "payload", label: "Encrypted payload", start: head.payloadOffset, end: total });
  return fields;
}

/** One selection controls the field name, highlighted segment and byte window.
 * Each supplied window is bounded by its caller. Live windows end at the table. */
export function FieldDetail({ fields, selectedId, select, windows }: {
  fields: ContainerField[];
  selectedId: string;
  select: (id: string) => void;
  windows: { label: string; bytes: Uint8Array }[];
}) {
  const field = fields.find(item => item.id === selectedId) ?? fields[0]!;
  return <div className="kf-fields">
    <label>Inspect a field
      <select value={field.id} onChange={event => select(event.target.value)}>
        {fields.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
      </select>
    </label>
    <div className="kf-field-map" aria-hidden="true">
      {fields.map(item => <span key={item.id} data-field={item.id} data-selected={item.id === field.id}
        style={{ flexGrow: item.end - item.start }}/>)}
    </div>
    <p><strong>{field.label}</strong> · bytes {field.start}–{field.end - 1} · {field.end - field.start} B</p>
    {windows.map(({ label, bytes }) => {
      const end = Math.min(field.end, bytes.length, field.start + 16);
      if (end <= field.start) return <p key={label}>Payload range only. The inspector reads the header.</p>;
      const preview = Array.from(bytes.subarray(field.start, end), b => b.toString(16).padStart(2, "0")).join(" ");
      return <p className="kf-field-hex" key={label}>{label} · bytes {field.start}–{end - 1}<br/><code>{preview}</code></p>;
    })}
  </div>;
}
