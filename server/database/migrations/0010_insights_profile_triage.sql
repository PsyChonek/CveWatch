CREATE TYPE "public"."ai_triage" AS ENUM('off', 'label', 'downgrade', 'suppress');--> statement-breakpoint
CREATE TABLE "cve_insights" (
	"cve_id" text PRIMARY KEY NOT NULL,
	"description_hash" text NOT NULL,
	"model" text NOT NULL,
	"prompt_version" integer NOT NULL,
	"fields" jsonb NOT NULL,
	"conflict" boolean DEFAULT false NOT NULL,
	"input_tokens" integer DEFAULT 0 NOT NULL,
	"output_tokens" integer DEFAULT 0 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "watches" ADD COLUMN "profile" jsonb DEFAULT '{}'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "watches" ADD COLUMN "ai_triage" "ai_triage" DEFAULT 'label' NOT NULL;--> statement-breakpoint
ALTER TABLE "cve_insights" ADD CONSTRAINT "cve_insights_cve_id_cves_id_fk" FOREIGN KEY ("cve_id") REFERENCES "public"."cves"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "cve_insights_created_idx" ON "cve_insights" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "cves_kev_added_idx" ON "cves" USING btree ("kev_added_at") WHERE "cves"."kev_added_at" is not null;