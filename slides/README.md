# Slides and Interactive Demo Console

This directory contains the 17-slide HTML presentation deck and the local command runner used for the talk titled "Kernel-Level AI Guardrails: eBPF-Driven Data Leak Prevention for Edge LLMs", which got presented at The Linux Foundation's ONE Summit Japan 2026.

## Deck Structure (17 Slides)

The deck is generated from `slides/outline.md` and is structured as follows:

- **Slides 1–4 (Introduction):** Cover, speakers, session disclaimer, and agenda.
- **Slides 5–9 (Context and Design):** Edge Large Language Model (LLM) context, problem statement, the existing sidecar proxy pattern, the sidecarless approach and architecture, and the eBPF-based approach with the demo setup.
- **Slides 10–11 (Live Demos with an Embedded Terminal):**
  - **Demo 1:** Local redaction, benchmark, and real model.
  - **Demo 2:** Live Data Leak Prevention (DLP) rule reload, zero-gap restart, and cloud LLM gateway. The `refresh-cloud-token` command refreshes the access token for the cloud step.
- **Slides 12–14 (Results and Takeaways):** Measured results, the sidecar vs. sidecarless summary, and takeaways and limitations.
- **Slide 15 (Closing):** Closing and questions.
- **Slides 16–17 (Appendix A–B):** CPU, memory, and real models, followed by the experimental setup and stack.

## Running the Live Deck

Start the local runner from the repository root:

```bash
python3 slides/serve.py
```

The `serve.py` script binds to `127.0.0.1:8765`, prints the URL to open once with a random token inside it, and executes **only** the allowlisted commands declared in `slides/commands.json` (no shell interpretation).

If the browser runs on a separate laptop (for example, macOS over SSH), forward the port:

```bash
ssh -L 8765:127.0.0.1:8765 <workstation>
```

Then open the printed `http://127.0.0.1:8765/?token=...` URL in the browser.

## Rebuilding the Deck

Regenerate the deck by running:

```bash
python3 slides/build.py
```

This regenerates `slides/index.html` (embedding speaker portraits from `slides/src/speakers/` and the ONE Summit Japan header logo from `slides/assets/one-summit-logo.svg` when present), `slides/charts/*.svg`, and `slides/google-slides-notes.md` directly from `slides/outline.md`, `slides/src/*`, `slides/commands.json`, and the stored benchmark CSVs under `results/`.

## Keyboard Shortcuts

- `Left` / `Right` / `Space`: Navigate between slides.
- `N`: Toggle the speaker notes drawer.
- `D`: Toggle the Light / Midnight Obsidian Dark theme.
- `E`: Expand or restore the live demo terminal.
- `A`: Jump to the first appendix slide.
- `F`: Toggle fullscreen.
- `1`–`17` + `Enter`: Jump directly to a slide.
- `?` or `H`: Open the shortcuts dialog.
