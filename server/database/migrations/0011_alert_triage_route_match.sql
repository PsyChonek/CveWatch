CREATE TYPE "public"."triage_status" AS ENUM('none', 'pending', 'done', 'timed_out');--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "triage_status" "triage_status" DEFAULT 'none' NOT NULL;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "verdict" text;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "verdict_rule" text;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "verdict_facts" text[] DEFAULT '{}'::text[] NOT NULL;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "verdict_reason" text;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "verdict_reason_key" text;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "verdict_reason_params" jsonb;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "feedback" text;--> statement-breakpoint
ALTER TABLE "alerts" ADD COLUMN "feedback_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "watch_channels" ADD COLUMN "match" text DEFAULT 'all' NOT NULL;--> statement-breakpoint
CREATE INDEX "alerts_pending_idx" ON "alerts" USING btree ("created_at") WHERE "alerts"."triage_status" = 'pending';