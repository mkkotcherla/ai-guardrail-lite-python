# Python v0.1.0 release verification

PyPI JSON and Simple endpoints returned HTTP 404 for `ai-guardrail-lite` on December 2, 2026. Availability could change before approval.

## Checks

- The published npm 0.1.0 tarball was downloaded and matched the verified local reference byte for byte. The Python port matched decisions, sanitized prompts, and violation metadata on 75 comparisons from 25 synthetic inputs across three modes.
- The wheel installed in fresh environments on CPython 3.11.15, 3.12.8, 3.13.13 and 3.14.4 on macOS. All 12 test methods and both runnable examples passed on each.
- A separate installation from the source distribution on CPython 3.12.8 built successfully and passed the same tests and examples. Both artifacts passed strict Twine checks. The installed metadata declares MIT and zero runtime dependencies.
- The wheel contains only library files, typing marker, license and distribution metadata. The sdist additionally contains packaging inputs, tests, examples and project documentation.
- The Python port uses cooperative task cancellation, Python string indexes for plugin spans and rejects surrogate code points. Framework and provider SDK adapters remain outside the Python core.

## Artifacts and SHA-256

| Artifact | SHA-256 |
|---|---|
| `ai_guardrail_lite-0.1.0-py3-none-any.whl` | `cd525f7bab3dd8f548f3978c3ecedfe5c4ea40322107660da211e128590bb878` |
| `ai_guardrail_lite-0.1.0.tar.gz` | `9ca28f5d9076fecf8e9eb03ed537de5234e32c57a4f70eeb1751714158d6ae89` |

The canonical source is [mkkotcherla/ai-guardrail-lite-python](https://github.com/mkkotcherla/ai-guardrail-lite-python). PyPI publication awaits approval.
