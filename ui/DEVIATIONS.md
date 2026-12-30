# AgentShield UI – Deviations from Stitch mockups

Each entry lists a Stitch mockup detail that Gradio cannot render directly, plus the substitute used.

## Batch 1 – Design tokens, app shell, Login

- **Material Symbols icon font**: the mockups use Google's Material Symbols Outlined font. The substitute is small inline SVG line icons in `ui/components.py` (dot, warning triangle, cross, tool marker, shield) so icons work offline.
- **Google Fonts (Inter / Source Code Pro)**: loaded by the browser only when online. Every font stack includes system fallbacks (`ui/theme.py`) and the app stays usable offline.
- **Overlay password eye button**: the mockup has a show/hide passcode icon inside the passcode field. Gradio's `gr.Textbox(type="password")` has no slot for a custom inner button without Gradio JavaScript; the substitute is the native password field with placeholder `Enter passcode`.
- **Dismissible banners**: `components.banner(..., dismissible=True)` emits the close button markup, but Gradio HTML components cannot hide themselves without app JavaScript. Batch 1 shell banners (model status) are not dismissible by design, so no dismiss behaviour is wired yet.
- **Header logo image**: the mockup uses the Stitch logo. The app shows `assets/logo.png` when it exists, else an empty rounded square placeholder (no crash).
- **Light theme**: the mockups only define the dark palette. Light tokens in `ui/style.css` are derived from the same roles (white cards, slate borders, dark text) so the existing Settings theme switch keeps working.
- **Gradio 6 `theme` in FastAPI mount**: Gradio 6.34.0 moved `theme` / `css` from `gr.Blocks()` to `launch()` and `mount_gradio_app()`. `ui/dashboard.py:main()` passes `css=CUSTOM_CSS` and `theme=build_theme()`. `app.py` (not editable in this task) passes `css=CUSTOM_CSS` to `mount_gradio_app()` but not `theme`; all visual tokens come from CSS variables in `CUSTOM_CSS`, so colors still apply. Recommendation: add `theme=build_theme()` to `app.py`'s `mount_gradio_app()` call.
- **Session status badge in the header**: shown only after sign-in, because the Login mockup shows only the Connected dot.
