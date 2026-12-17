ALTER TABLE "users" ADD COLUMN "name_custom" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "github_id" text;--> statement-breakpoint
CREATE UNIQUE INDEX "users_github_id_uq" ON "users" USING btree ("github_id");