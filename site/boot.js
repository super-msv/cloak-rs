// Runs before the page is drawn: marks it as scripted (headings decode,
// panels reveal), unless ?still asks for everything shown at once. A file,
// not inline, so the Content-Security-Policy can allow scripts from this
// site only.
if (!location.search.includes("still")) document.documentElement.classList.add("js");
