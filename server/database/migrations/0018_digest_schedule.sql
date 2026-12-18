ALTER TYPE "public"."watch_mode" ADD VALUE 'weekly';--> statement-breakpoint
ALTER TABLE "channels" ADD COLUMN "heartbeat_day" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "channels" ADD COLUMN "heartbeat_hour" integer DEFAULT 8 NOT NULL;--> statement-breakpoint
ALTER TABLE "channels" ADD COLUMN "heartbeat_time_zone" text DEFAULT 'UTC' NOT NULL;--> statement-breakpoint
ALTER TABLE "channels" ADD COLUMN "last_heartbeat_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "watches" ADD COLUMN "digest_day" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "watches" ADD COLUMN "digest_time_zone" text DEFAULT 'UTC' NOT NULL;