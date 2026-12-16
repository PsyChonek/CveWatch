ALTER TABLE "watch_channels" ADD COLUMN "conditions" jsonb DEFAULT '[]'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "watch_channels" ADD COLUMN "template" text;