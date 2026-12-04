# Test generation

```bash
auditwright gen-tests             # preview: which functions are untested, which are skipped and why
auditwright gen-tests --write     # write tests/generated/test_aw_<module>.py
python -m pytest tests/generated
```

## What gets generated

For every public, top-level Python function that no existing test mentions, a parametrised pytest
test calls the function once per unusual input, varying one parameter at a time while the others take
ordinary values. Inputs are chosen from the type hints and are always type-correct:

| Type | Example inputs |
|---|---|
| `str` | empty, whitespace, 100,000 characters, `../../etc/passwd`, SQL and shell injection strings, `<script>`, template syntax, a null byte, zero-width and right-to-left override characters, format-string tokens, combining characters |
| `Path` | the same strings as paths |
| `int` / `float` | 0, -1, 2^31 boundaries, -2^63, 10^30; NaN, infinities, -0.0, the smallest subnormal |
| `bytes` | empty, all 256 byte values, 64 KB of zeros, invalid UTF-8 |
| `list[X]` / `dict[K, V]` | empty, one element of each edge case of X, 10,000 elements, `__proto__` keys, 500-level nesting |
| `Optional[...]`, `X \| None` | `None` plus the cases above |

Each call must finish within the time limit (default 5 s) and either return or raise an input-validation
error (`ValueError`, `TypeError`, `OverflowError`, `UnicodeError`, `ArithmeticError`, `LookupError`,
`RecursionError`, `OSError`). Anything else (an `AttributeError` on unexpected input, a crash, a hang,
catastrophic regex backtracking) fails the test and points at a real robustness or security bug.

## What is never called

Generated tests must be safe to run, so a function is skipped (and listed with the reason) when:

- its name suggests side effects (`delete`, `send`, `write`, `deploy`, `charge`, ...);
- it calls anything that writes, deletes, executes, or talks to the network, directly **or through other
  functions in the project** (calls are followed across modules);
- it lives in an entry-point module (`cli`, `main`, `app`, `server`, `tasks`, ...) or is decorated
  (route handlers, CLI commands);
- a required parameter has no type hint or needs a project-specific type.

Review generated files before committing them, like any generated code.
