ALTER TABLE "alerts" ADD COLUMN "event" text;--> statement-breakpoint
ALTER TABLE "channels" ADD COLUMN "group_alerts" boolean DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE "deliveries" ADD COLUMN "event" text;