# Fixtures

Every file here is **synthetic**. Field names, types, codes and statuses
follow Salve; everything else is invented: which items there are, how many,
in what order, and every date, amount and text. Each answer is shaped from
the selection set of the query in `src/queries.rs` that asks for it, which is
what Salve's web app sends, and from Amazon Cognito's documented answers for
the sign-in. Keys, nesting and the aliases the queries use (`name: filename`,
`uri: url`, `sentdate: date`) follow the queries exactly.

The values are dummies:

- the patient is `Jane Example`, `patient@example.com`, patient id `100001`;
- the clinic is `Example Fertility` (`clinic-0001`), its staff `Nurse
  Example`, `Dr Example` and `Billing Example`;
- the masked phone number is `+*******0000`;
- ids are short invented numbers (`2001`, `7101`), and dates are in 2024,
  2025 and 2030;
- the files the stub serves are generated in `tests/common/mod.rs` (a
  minimal PDF and PNG), and none is tracked.

`{SALT}`, `{SRP_B}`, `{SECRET_BLOCK}`, `{USER_ID}`, `{SESSION}`, `{ID}`,
`{ACCESS}`, `{REFRESH}` and `{LINK}` are filled in by the stub per request.

`tests/no_personal_data.rs` checks the identity fields here against these
dummies, and every tracked file for personal-data shapes.

`../written-by-v0.1.2.json` is a config, a vault (its files in base64) and
the vault's key written by salve v0.1.2's own code with dummy values: two
profiles, one with a label of its own, each with a sign-in, and a sign-in of
the second waiting on its code. The key was made for this file.
