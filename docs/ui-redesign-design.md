# Password Strength Checker — UI Redesign Design Doc

## Summary

Redesign the Flask Password Strength Checker interface with a clean, Linear-inspired developer aesthetic, OS-aware light/dark theming with a one-click header toggle, and a two-column desktop dashboard layout that keeps the input, live strength meter, analysis breakdown, and suggestions visible above the fold at 1280×720 while stacking cleanly on mobile.

## Terms

- **Dashboard grid**: Two-column desktop layout pairing primary controls (input, strength meter, generator) on the left with analysis breakdown and improvement suggestions on the right. Avoid: "hero section", "split screen".
- **Theme override**: Explicit user choice (`light` or `dark`) saved in SQLite `application_settings`, overriding the initial OS `prefers-color-scheme` detection. Avoid: "auto dark".

## Why

The previous UI used default Bootstrap 5 card styling and a single narrow column, pushing the breakdown and suggestions below the fold on laptop screens. The goal is a crisp, modern, human-designed UI suitable for internship submission while preserving real-time client-side analysis and strict no-storage privacy guarantees.

## Locked Decisions

### Q1 — Visual aesthetic: **A — Clean developer / Linear-inspired**
Neutral slate/zinc palette, crisp 1px borders, tight sans-serif typography, minimal shadows, restrained semantic colors (emerald/amber/rose) reserved strictly for strength signals. This was a pure taste choice (`yours`) with no quantitative axis ratings.

- **Rejected B (Cybersecurity terminal / dark-first):** Strong thematic fit but feels less versatile for evaluators expecting clean light/dark parity.
- **Rejected C (Soft modern SaaS / Stripe-like):** Slightly more decorative/gradient-heavy than desired.
- **Rejected D (Editorial / minimalist Swiss):** Less suited for an interactive developer tool.

### Q3 — Main Checker desktop layout: **A — Two-column dashboard grid**

| Option | UX | Correctness | Risk | Cost |
| --- | --- | --- | --- | --- |
| **A. Two-column dashboard grid** | good | good | good | good |
| B. Single centered compact column | mixed | good | good | good |
| C. Full-width hero + 3-column summary strip | mixed | mixed | good | good |

Best on every axis: keeps input, live score bar, every check pill, and improvement tips all visible at once without scrolling on a 1280×720 laptop screen, and collapses cleanly to one column on phones.

- **Rejected B:** Still cramped vertically on short laptop viewports.
- **Rejected C:** Separates the score from the input controls awkwardly.

## Routine Choices

- **Q2 — Default theme:** Respect the user's OS preference (`prefers-color-scheme`), with a one-click header toggle to override and persist in SQLite `application_settings`.

## Verified Facts

- Client-side analysis runs in `static/js/script.js` with zero network requests during typing.
- `application_settings` already persists `theme`, `show_suggestions`, and `enable_password_generator` per anonymous session UUID in SQLite.
- `pytest -v` passes 29/29 tests covering evaluator logic, routes, privacy, and schema.

## Risks

- Changing Bootstrap utility assumptions requires keeping all existing element IDs (`#password`, `#toggle-password`, `#clear-btn`, `#generate-btn`, `#result-section`, `#strength-badge`, `#strength-bar`, `#score-value`, `#checks-grid`, `#reasons-list`, `#suggestions-list`) intact so `script.js` continues to work seamlessly.

## Deferred

None.

## Open Threads

None.
