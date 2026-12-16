ALTER TABLE "watches" ADD COLUMN "key" text;--> statement-breakpoint
CREATE UNIQUE INDEX "watches_user_key_uq" ON "watches" USING btree ("user_id","key") WHERE "watches"."key" is not null;