// Authentication and admin screens are client-only and dynamic.
// Disabling prerendering lets the static server fall back to 200.html with absolute asset paths.
export const ssr = false;
export const prerender = false;
