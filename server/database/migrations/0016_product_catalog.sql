-- Catalog keys of a CVE's affected entries, the only implementation (shared/catalog.ts): both
-- names lower-cased, underscores as spaces, runs of whitespace as one space, trimmed; a
-- product that is empty or a placeholder has no key, a placeholder vendor becomes ''.
-- IMMUTABLE so cves.product_keys can be a stored generated column.
CREATE OR REPLACE FUNCTION cvewatch_product_key(vendor text, product text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE WHEN n.p IN ('', 'n/a', 'unknown', '-', '*') THEN NULL
    ELSE (CASE WHEN n.v IN ('', 'n/a', 'unknown', '-', '*') THEN '' ELSE n.v END) || '|' || n.p END
  FROM (SELECT
    btrim(regexp_replace(replace(lower(coalesce(vendor, '')), '_', ' '), '\s+', ' ', 'g')) AS v,
    btrim(regexp_replace(replace(lower(coalesce(product, '')), '_', ' '), '\s+', ' ', 'g')) AS p) n
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION cvewatch_product_keys(affected jsonb) RETURNS text[]
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT coalesce(array_agg(DISTINCT k ORDER BY k), '{}'::text[])
  FROM (
    SELECT cvewatch_product_key(a->>'vendor', a->>'product') AS k
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(affected) = 'array' THEN affected ELSE '[]'::jsonb END) a
  ) s
  WHERE k IS NOT NULL
$$;--> statement-breakpoint
CREATE TABLE "inventory_items" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"team_id" uuid NOT NULL,
	"user_id" uuid,
	"kind" text NOT NULL,
	"key" text NOT NULL,
	"vendor" text DEFAULT '' NOT NULL,
	"product" text NOT NULL,
	"ecosystem" text,
	"versions" text[] DEFAULT '{}'::text[] NOT NULL,
	"note" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "products" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"key" text NOT NULL,
	"slug" text NOT NULL,
	"vendor_slug" text NOT NULL,
	"vendor" text NOT NULL,
	"product" text NOT NULL,
	"cve_count" integer DEFAULT 0 NOT NULL,
	"kev_count" integer DEFAULT 0 NOT NULL,
	"critical_count" integer DEFAULT 0 NOT NULL,
	"high_count" integer DEFAULT 0 NOT NULL,
	"latest_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "cves" ADD COLUMN "product_keys" text[] GENERATED ALWAYS AS (cvewatch_product_keys(affected)) STORED NOT NULL;--> statement-breakpoint
ALTER TABLE "inventory_items" ADD CONSTRAINT "inventory_items_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "inventory_items" ADD CONSTRAINT "inventory_items_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "inventory_items_team_key_uq" ON "inventory_items" USING btree ("team_id","key");--> statement-breakpoint
CREATE UNIQUE INDEX "products_key_uq" ON "products" USING btree ("key");--> statement-breakpoint
CREATE UNIQUE INDEX "products_slug_uq" ON "products" USING btree ("slug");--> statement-breakpoint
CREATE INDEX "products_vendor_slug_idx" ON "products" USING btree ("vendor_slug","cve_count");--> statement-breakpoint
CREATE INDEX "products_cve_count_idx" ON "products" USING btree ("cve_count");--> statement-breakpoint
CREATE INDEX "products_key_trgm_idx" ON "products" USING gin ("key" gin_trgm_ops);--> statement-breakpoint
CREATE INDEX "cves_product_keys_idx" ON "cves" USING gin ("product_keys");