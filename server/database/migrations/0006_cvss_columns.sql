ALTER TABLE "cves" ADD COLUMN "cvss_av" text;--> statement-breakpoint
ALTER TABLE "cves" ADD COLUMN "cvss_ac" text;--> statement-breakpoint
ALTER TABLE "cves" ADD COLUMN "cvss_at" text;--> statement-breakpoint
ALTER TABLE "cves" ADD COLUMN "cvss_pr" text;--> statement-breakpoint
ALTER TABLE "cves" ADD COLUMN "cvss_ui" text;--> statement-breakpoint
ALTER TABLE "cves" ADD COLUMN "cvss_scope" text;--> statement-breakpoint
-- Backfill from cvss_vector in SQL: it is one pass over the table and needs no app
-- code at boot. The patterns follow cvssColumns() in shared/cvss.ts, metric by
-- metric, so a metric that is missing or has an unknown value stays null.
-- Scope is v3 only and AT is v4 only; UI differs by version (R in v3, P and A in v4).
UPDATE "cves" SET
  "cvss_av" = substring("cvss_vector" from '/AV:([NALP])(?:/|$)'),
  "cvss_ac" = substring("cvss_vector" from '/AC:([LH])(?:/|$)'),
  "cvss_pr" = substring("cvss_vector" from '/PR:([NLH])(?:/|$)'),
  "cvss_ui" = substring("cvss_vector" from '/UI:([NR])(?:/|$)'),
  "cvss_scope" = substring("cvss_vector" from '/S:([UC])(?:/|$)')
WHERE "cvss_vector" ~ '^CVSS:3[.][01]/';--> statement-breakpoint
UPDATE "cves" SET
  "cvss_av" = substring("cvss_vector" from '/AV:([NALP])(?:/|$)'),
  "cvss_ac" = substring("cvss_vector" from '/AC:([LH])(?:/|$)'),
  "cvss_at" = substring("cvss_vector" from '/AT:([NP])(?:/|$)'),
  "cvss_pr" = substring("cvss_vector" from '/PR:([NLH])(?:/|$)'),
  "cvss_ui" = substring("cvss_vector" from '/UI:([NPA])(?:/|$)')
WHERE "cvss_vector" ~ '^CVSS:4[.]0/';
