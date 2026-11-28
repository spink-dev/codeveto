// Motion pre-paint (home hero only): with script and without reduced motion, hide the
// headline and the terminal output until their islands have set the start state. The
// timeout shows the final state if the islands never load. No script, no classes: the
// server-rendered text shows as is. A classic, parser-blocking script (not a module), so
// it runs before the headline below it is parsed and painted.
(function () {
  var d = document.documentElement;
  if (!window.matchMedia || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  d.classList.add('cv-intro', 'cv-intro-term');
  setTimeout(function () {
    d.classList.remove('cv-intro', 'cv-intro-term');
  }, 3000);
})();
