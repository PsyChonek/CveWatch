## What and why

<!-- What this changes and the problem it solves. Link the issue: Closes #123 -->

## How it was tested

<!-- Commands you ran and what you checked by hand. For UI changes, screenshots at desktop and mobile width, in English and Czech. -->

## Checklist

- [ ] `pnpm check` passes (lint, typecheck, unit tests)
- [ ] New or changed API routes that touch user data use `requireUserId` and `ownedWatch`/`ownedChannel`, and `tests/db/authz.test.ts` covers them (`pnpm test:db`)
- [ ] User-facing text is in both `i18n/locales/en.json` and `cs.json`
- [ ] Schema changes come with a generated migration I have read (`pnpm db:generate`)
- [ ] No secrets, tokens or personal data in code, tests, fixtures or screenshots
- [ ] I have signed the [CLA](https://github.com/PsyChonek/CveWatch/blob/main/CLA.md) (the bot asks on your first pull request)
