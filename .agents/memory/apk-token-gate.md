---
name: APK ownership token gate
description: How the Telegram bot verifies an uploaded APK is "ours" before processing.
---

# APK ownership token gate

The bot only processes APKs built from the owner's own source. The marker is a
Kotlin class `MrRobotApi` in a `network` package.

## The key lesson
A compiled APK does **not** contain `.kt` source files — so checking for a
`MrRobotApi.kt` ZIP entry alone almost never matches a real release build and
would reject the owner's own app. The class name instead lives in the DEX string
table as a type descriptor like `Lcom/.../network/MrRobotApi;` (plain MUTF-8 /
ASCII bytes). So verification reads `classes*.dex` bytes and looks for the
substring `network/MrRobotApi`.

**How to apply:** treat verified if EITHER a ZIP entry path ends with
`network/MrRobotApi.kt` (source bundled as asset) OR a `classes*.dex` contains
`b"network/MrRobotApi"`. Require the package+class (`network/MrRobotApi`), not the
bare class name, to avoid coincidental matches. Catch `BadZipFile`/`OSError` →
False for corrupt/non-ZIP uploads.

## Why it's intentionally weak
This is a *lightweight* marker gate: a determined attacker can inject the same
string/file into any APK and pass. That is acceptable here — the project's stated
threat model is "casual, not determined attacker". Do not over-engineer this into
cryptographic ownership proof unless the user explicitly asks (it would also
require changing the app's build to embed a signed token).

## Where it runs
First thing after download in the bot's `handle_document`, before any name prompt
or pipeline work. On failure: delete the workdir (no temp leak), set no pending
state, reply "Invalid token." and stop. The legacy web/API path is not gated.
