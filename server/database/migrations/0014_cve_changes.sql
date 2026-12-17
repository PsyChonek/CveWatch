CREATE TABLE "cve_changes" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"cve_id" text NOT NULL,
	"field" text NOT NULL,
	"from_value" real,
	"to_value" real,
	"changed_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "cve_changes" ADD CONSTRAINT "cve_changes_cve_id_cves_id_fk" FOREIGN KEY ("cve_id") REFERENCES "public"."cves"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "cve_changes_cve_changed_idx" ON "cve_changes" USING btree ("cve_id","changed_at");