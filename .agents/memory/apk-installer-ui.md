---
name: Installer progress-bar honesty
description: When the SAI-in-a-box installer may show its progress bar, and an OEM PackageInstaller quirk.
---

# Installer progress bar — only show during the REAL install

The installer's horizontal progress bar must NOT appear while it re-signs the
payload and streams splits into the `PackageInstaller` session — that is only
*preparation*. The actual OS install starts after the user taps Install in
Android's own confirm dialog. Showing the bar on the first "Install" tap made
users think installing had already begun.

So: keep the bar hidden during prep (status text only: "Preparing update..." →
"Waiting for confirmation..."), and only reveal it once the install is genuinely
underway, then 100% on `STATUS_SUCCESS`.

## OEM quirk that drove the design
There is **no callback** for "user tapped confirm". The only signal is whether
the committed session is still alive (`getPackageInstaller().getSessionInfo(id)
!= null`) when we return via `onResume`. BUT on some OEMs a *just-dismissed*
session lingers non-null for ~one poll before the system abandons it. So a single
"session alive" check is not proof of confirmation.

**Rule:** require the session to stay alive across **two consecutive ~1.2s polls**
before revealing the bar (debounce). A dismissal is then caught on the next poll
(session gone → reset to idle) instead of briefly flashing the bar. Reset the
debounce counter on every fresh confirm cycle and in all terminal status paths.
