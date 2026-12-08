export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function fmtMs(val: number | null | undefined): string {
  if (val === null || val === undefined) return '';
  return Number.isInteger(val) ? String(val) : val.toFixed(1);
}

export function fmtPct(val: number): string {
  return `${Number.isInteger(val) ? val : val.toFixed(1)}%`;
}
