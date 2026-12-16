CREATE TABLE "vuln_names" (
	"cve_id" text NOT NULL,
	"name" text NOT NULL,
	"key" text NOT NULL,
	CONSTRAINT "vuln_names_cve_id_name_pk" PRIMARY KEY("cve_id","name")
);
--> statement-breakpoint
CREATE INDEX "vuln_names_key_idx" ON "vuln_names" USING btree ("key");