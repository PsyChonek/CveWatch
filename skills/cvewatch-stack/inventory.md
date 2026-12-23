# Inventory: what to read and how it becomes rules

Read names and versions only. Never copy file contents into a tool call.

## Rule types

| Rule | Use it for | Notes |
| --- | --- | --- |
| `package` | Anything from a package registry | `{ "type": "package", "ecosystem": "npm", "name": "lodash", "versions": ["4.17.20"] }`. Most precise. Names compare case-insensitively and are otherwise exact. |
| `product` | Software without a package, and OS or runtime components | `{ "type": "product", "vendor": "red hat", "product": "keycloak", "versions": ["24.0.1"] }`. `vendor` is optional. Matches how CVE records name the product (CPE vendor and product, or the record's own names). `exclude` (optional) lists terms that take a product name out of the rule: `{ "product": ".net", "exclude": ["framework"] }` is the .NET runtime of any version without .NET Framework. |
| `keyword` | Distinctive product names when no `product` rule is known to work | Matches the whole term anywhere in the CVE text, so `nginx` and `postgresql` are fine, while `go`, `node`, `core` or `rust` are noise. No `versions`. A name other projects mention (`keycloak` hits Quarkus and WildFly CVEs) gets noisy: the preview's `keywords` counts the matches per vendor and proposes the `product` rule, so switch when it does. |
| `repo` | Release notifications for a GitHub repository | `{ "type": "repo", "value": "nginx/nginx" }`. Skip unless the user wants release alerts. |

To check how records name a product, call `search_cves` with the name and read the `affected` entries (`vendor/product`) of a few results. One read call is enough. Use those spellings in the `product` rule, then confirm with the preview.

## Ecosystems

The `ecosystem` value of a `package` rule must be one of: `npm`, `nuget`, `maven`, `pip`, `go`, `rubygems`, `composer`, `rust`, `actions`, `pub`, `swift`, `erlang`. The first eight have a version comparator. For `actions`, `pub`, `swift` and `erlang` versions never exclude an alert, so leave `versions` out.

| Ecosystem | Files | Name | Direct dependencies |
| --- | --- | --- | --- |
| `npm` | `package.json` with `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` or `bun.lock` | `name` or `@scope/name` | `dependencies` of each `package.json` (pnpm: each importer of the lockfile). Add `devDependencies` only if asked. |
| `nuget` | `*.csproj`, `Directory.Packages.props`, `packages.lock.json` | package id | `PackageReference` entries. In `packages.lock.json`, entries with `"type": "Direct"`. |
| `maven` | `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile` | `groupId:artifactId` | What the build file declares. Take the version from the lockfile, or from the pom when it is a literal or a resolved property. Leave `versions` out when it comes from a BOM you cannot resolve. |
| `pip` | `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock` | project name as the lock writes it | Entries of `pyproject.toml` `dependencies`, `requirements.in`, or the top level of a requirements file. Pinned `==` versions only. |
| `go` | `go.mod`, `go.sum` | module path | `require` lines without `// indirect`. The `go` directive is the toolchain: use a `product` or `keyword` rule for Go itself. |
| `rust` | `Cargo.toml`, `Cargo.lock` | crate name | `[dependencies]` of `Cargo.toml`, versions from `Cargo.lock`. |
| `rubygems` | `Gemfile`, `Gemfile.lock` | gem name | Gems named in `Gemfile`, versions from `Gemfile.lock`. |
| `composer` | `composer.json`, `composer.lock` | `vendor/package` | `require`, without `php` and `ext-*`. |
| `actions` | `.github/workflows/*.yml` | `owner/repo` of each `uses:` | Skip by default. Add only if the user cares about workflow supply chain advisories. |

## Versions

- Use exact versions that are really deployed, from a lockfile or an image you can inspect: `4.17.20`, `1.2.3`.
- Never send a range (`^4.17`, `>=2`), a floating tag (`latest`, `lts`, `stable`) or a partial version (`24`, `17.2`). A partial version is read as `24.0.0`, and a CVE that starts at 24.2.0 would then be dropped for a service running 24.5.0. When you only know the major, leave `versions` out. The watch then alerts on every CVE of the product, which is the safe direction. You can tell the user which command shows the exact version (for example `node --version` inside the image).
- Never truncate a `versions` list. A CVE is dropped only when it excludes every listed version, so a cut list can hide a real alert. A rule holds at most 20 versions. If a package appears in more than 20 versions (a large monorepo), send none.
- Skip any entry whose version is `workspace:*`, `file:`, `link:`, a git URL or a local path. Those are internal.

## Containers and orchestration

- `Dockerfile`: every `FROM image:tag`. Official images name the software: `node`, `python`, `golang`, `postgres`, `redis`, `nginx`, `openjdk`, `mcr.microsoft.com/dotnet/*`. Make a rule for the software, not the image name. An OS tag (`alpine`, `debian`, `ubuntu`) is `os: ["linux"]` in the profile. Add OS rules only if the user asks, because an image's OS packages are better covered by an SBOM of the built image.
- Compose `image:` and Kubernetes `containers[].image`, Helm values with `image.tag`: same treatment. Ignore images that are private registry builds of the user's own code.
- Terraform: managed services with an engine and version (`aws_db_instance`, `aws_elasticache_*`, `azurerm_*_server`, `google_sql_database_instance`, cluster versions). Make a `product` or `keyword` rule for the engine. Managed services are patched by the provider, so tell the user these alerts are informational. A version like `16` is partial, so leave `versions` out.
- Do not read `*.tfvars`, `terraform.tfstate` or Kubernetes `Secret` objects.

## On a host

Only when the user named a host and you run on it. Read `/etc/os-release` for the OS, then the core services that are running (web server, database, SSH, container runtime) and their exact versions through the package manager (`dpkg-query -W nginx`, `rpm -q nginx`) or the service's own `-v`. Do not list every package and do not add the kernel: kernel CVEs are numerous and rarely actionable.

## Starting points for common infrastructure

Rules the CVEWatch editor itself suggests for these names. They work with real records, and the preview confirms them for the user's data.

| Name | Rules |
| --- | --- |
| nginx | `keyword` nginx |
| postgresql | `keyword` postgresql |
| redis | `keyword` redis |
| openssl | `keyword` openssl |
| node.js | `keyword` node.js |
| docker | `keyword` docker, `keyword` containerd, `keyword` runc, `keyword` moby |
| kubernetes | `keyword` kubernetes, `keyword` ingress-nginx |
| keycloak | `keyword` keycloak, `keyword` red hat build of keycloak, `keyword` red hat single sign-on, `package` maven `org.keycloak:keycloak-services` |
| .net | `product` microsoft / .net framework for .NET Framework, `product` microsoft / .net with `exclude: ["framework"]` for the .NET runtime (5 and later); use only the one the stack runs |
| asp.net | `product` microsoft / asp.net core, `product` microsoft / .net framework |
| iis | `product` microsoft / windows server, `keyword` internet information services |
| sql server | `product` microsoft / sql server |
| exchange | `product` microsoft / exchange server |
| windows server | `product` microsoft / windows server |

For other infrastructure, find the record spelling with `search_cves` as described above. The `repo` rules the editor also suggests (for example `nginx/nginx`) are for release alerts, so leave them out by default.
