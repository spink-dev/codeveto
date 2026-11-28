// Unhide the rule filter controls before first paint. A classic, parser-blocking script
// placed right after the controls, so currentScript's previous sibling is the filter.
document.currentScript.previousElementSibling.hidden = false;
