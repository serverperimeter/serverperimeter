# Contributing

Bug reports and small fixes are welcome. For a larger change, open an issue first, so that nobody works for nothing.

Before you send a change:

```bash
cargo test --manifest-path rs/Cargo.toml
cd web && npm install && npm run i18n && (cd ui && cargo test --lib)
```

[docs/testing.md](docs/testing.md) describes the tests with real HAProxy versions and servers. Texts shown to users exist in Turkish,
English and German; a new one is needed in all three.

## Your rights in what you send

The project is published under the AGPL-3.0 and also sold together with closed modules. Both are only possible if its owner may license
every part. By sending a contribution you agree that:

1. you wrote it, or have the right to pass it on;
2. it is published under the AGPL-3.0;
3. the owner of ServerPerimeter may also use, change and pass it on under other terms, commercial ones included, without time limit and
   without payment;
4. you keep your copyright and may use your work in any other way.

State this once in your pull request: "I agree to the contribution terms in CONTRIBUTING.md."
