# Console design system

TailDiscovery is an operations console. Keep navigation predictable and put the evidence behind a status next to the status itself. In the local preview, identify the data as synthetic before showing any counts. A missing signal is “Unavailable,” not a healthy indicator or a zero count. Never imply that a visible record was shared or that a peer is reachable.

## Visual hierarchy

- Use a charcoal canvas, slate surfaces, restrained blue for actions and focus, and green, amber, or red for status. Pair every status color with explicit text. Keep the light palette as a first-class counterpart selected by OS preference.
- Use system typography throughout, with monospace reserved for service types, hostnames, addresses, and IDs. Use tabular numerals for counts and port numbers. Keep wrapping enabled for long, untrusted values.
- Use a navigation rail on wider screens and wrap or collapse navigation on narrow screens. Stack panels and let service rows reflow instead of forcing viewport-wide horizontal scrolling. Place the current page and environment where they remain easy to identify.
- Keep the main heading, skip link, landmarks, focus indicator, and labels usable without JavaScript. A stale or empty result should explain what it means and give the operator the next useful action, if any.

## Behavior and assets

Render on the server with escaped templates and bundled CSS. No CDN, font service, remote avatar, analytics, or untrusted link target. The read-only preview offers navigation and filtering, not disabled-looking copies of unimplemented policy controls. Keep it useful at phone width and at 200% zoom. Verify actual layouts and contrast in both themes rather than assuming that meeting the palette is enough.
