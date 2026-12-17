CREATE TYPE "public"."team_role" AS ENUM('owner', 'admin', 'member', 'viewer');--> statement-breakpoint
CREATE TABLE "team_api_usage" (
	"day" date NOT NULL,
	"team_id" uuid NOT NULL,
	"metric" text NOT NULL,
	"requests" integer DEFAULT 0 NOT NULL,
	CONSTRAINT "team_api_usage_day_team_id_metric_pk" PRIMARY KEY("day","team_id","metric")
);
--> statement-breakpoint
CREATE TABLE "team_invites" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"team_id" uuid NOT NULL,
	"token_hash" text NOT NULL,
	"role" "team_role" NOT NULL,
	"created_by" uuid,
	"expires_at" timestamp with time zone NOT NULL,
	"used_at" timestamp with time zone,
	"used_by" uuid,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "team_members" (
	"team_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"role" "team_role" NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "team_members_team_id_user_id_pk" PRIMARY KEY("team_id","user_id")
);
--> statement-breakpoint
CREATE TABLE "teams" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"owner_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "channels" DROP CONSTRAINT "channels_user_id_users_id_fk";
--> statement-breakpoint
ALTER TABLE "watches" DROP CONSTRAINT "watches_user_id_users_id_fk";
--> statement-breakpoint
DROP INDEX "watches_user_key_uq";--> statement-breakpoint
ALTER TABLE "channels" ALTER COLUMN "user_id" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "watches" ALTER COLUMN "user_id" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "api_tokens" ADD COLUMN "team_id" uuid;--> statement-breakpoint
ALTER TABLE "channels" ADD COLUMN "team_id" uuid;--> statement-breakpoint
ALTER TABLE "telegram_links" ADD COLUMN "team_id" uuid;--> statement-breakpoint
ALTER TABLE "watches" ADD COLUMN "team_id" uuid;--> statement-breakpoint
-- Every existing user gets a team of their own, with the same id as the user so the
-- backfill below is a plain copy, and owns everything they had.
INSERT INTO "teams" ("id", "name", "owner_id", "created_at") SELECT "id", "name", "id", "created_at" FROM "users";--> statement-breakpoint
INSERT INTO "team_members" ("team_id", "user_id", "role", "created_at") SELECT "id", "id", 'owner', "created_at" FROM "users";--> statement-breakpoint
UPDATE "api_tokens" SET "team_id" = "user_id";--> statement-breakpoint
UPDATE "channels" SET "team_id" = "user_id";--> statement-breakpoint
UPDATE "telegram_links" SET "team_id" = "user_id";--> statement-breakpoint
UPDATE "watches" SET "team_id" = "user_id";--> statement-breakpoint
-- The image before teams inserts rows without a team (during the rollout, or after a
-- rollback). This fills in the team its user owns. Dropped by a later migration.
CREATE FUNCTION "cvewatch_fill_team_id"() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."team_id" IS NULL AND NEW."user_id" IS NOT NULL THEN
    SELECT "id" INTO NEW."team_id" FROM "teams" WHERE "owner_id" = NEW."user_id" ORDER BY "created_at" LIMIT 1;
  END IF;
  RETURN NEW;
END
$$;--> statement-breakpoint
CREATE TRIGGER "api_tokens_fill_team_id" BEFORE INSERT ON "api_tokens" FOR EACH ROW EXECUTE FUNCTION "cvewatch_fill_team_id"();--> statement-breakpoint
CREATE TRIGGER "channels_fill_team_id" BEFORE INSERT ON "channels" FOR EACH ROW EXECUTE FUNCTION "cvewatch_fill_team_id"();--> statement-breakpoint
CREATE TRIGGER "telegram_links_fill_team_id" BEFORE INSERT ON "telegram_links" FOR EACH ROW EXECUTE FUNCTION "cvewatch_fill_team_id"();--> statement-breakpoint
CREATE TRIGGER "watches_fill_team_id" BEFORE INSERT ON "watches" FOR EACH ROW EXECUTE FUNCTION "cvewatch_fill_team_id"();--> statement-breakpoint
ALTER TABLE "api_tokens" ALTER COLUMN "team_id" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "channels" ALTER COLUMN "team_id" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "telegram_links" ALTER COLUMN "team_id" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "watches" ALTER COLUMN "team_id" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "team_api_usage" ADD CONSTRAINT "team_api_usage_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "team_invites" ADD CONSTRAINT "team_invites_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "team_invites" ADD CONSTRAINT "team_invites_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "team_invites" ADD CONSTRAINT "team_invites_used_by_users_id_fk" FOREIGN KEY ("used_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "team_members" ADD CONSTRAINT "team_members_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "team_members" ADD CONSTRAINT "team_members_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "teams" ADD CONSTRAINT "teams_owner_id_users_id_fk" FOREIGN KEY ("owner_id") REFERENCES "public"."users"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "team_invites_hash_uq" ON "team_invites" USING btree ("token_hash");--> statement-breakpoint
CREATE INDEX "team_invites_team_idx" ON "team_invites" USING btree ("team_id");--> statement-breakpoint
CREATE INDEX "team_members_user_idx" ON "team_members" USING btree ("user_id");--> statement-breakpoint
CREATE UNIQUE INDEX "team_members_owner_uq" ON "team_members" USING btree ("team_id") WHERE "team_members"."role" = 'owner';--> statement-breakpoint
CREATE INDEX "teams_owner_idx" ON "teams" USING btree ("owner_id");--> statement-breakpoint
ALTER TABLE "api_tokens" ADD CONSTRAINT "api_tokens_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "channels" ADD CONSTRAINT "channels_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "channels" ADD CONSTRAINT "channels_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "telegram_links" ADD CONSTRAINT "telegram_links_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "watches" ADD CONSTRAINT "watches_team_id_teams_id_fk" FOREIGN KEY ("team_id") REFERENCES "public"."teams"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "watches" ADD CONSTRAINT "watches_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "api_tokens_team_idx" ON "api_tokens" USING btree ("team_id");--> statement-breakpoint
CREATE INDEX "channels_team_idx" ON "channels" USING btree ("team_id");--> statement-breakpoint
CREATE INDEX "watches_team_idx" ON "watches" USING btree ("team_id");--> statement-breakpoint
CREATE UNIQUE INDEX "watches_team_key_uq" ON "watches" USING btree ("team_id","key") WHERE "watches"."key" is not null;