// What date range the stored data covers. The first CVE List run backfills a fixed
// number of days, so every CVE published from (first ingest - backfill) on is stored.
// Older records exist too, but only those that were updated after the first run.
// If CVE records are ever pruned, the start moves to the prune cut-off instead.
export function completeFrom(firstIngest: Date | null, backfillDays: number): string | null {
  if (!firstIngest) return null
  const day = Date.UTC(firstIngest.getUTCFullYear(), firstIngest.getUTCMonth(), firstIngest.getUTCDate())
  return new Date(day - backfillDays * 86400000).toISOString().slice(0, 10)
}

// True when a period starting at `from` (YYYY-MM-DD) reaches before complete coverage.
export function startsBeforeCoverage(from: string, complete: string | null): boolean {
  return complete !== null && from < complete
}
