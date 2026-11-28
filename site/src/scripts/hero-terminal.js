// The terminal plays when in view. Below the fold, its island hides the output before
// the reader gets there, so it need not stay hidden from first paint. A classic script
// placed right after the terminal, so the terminal is already parsed when it runs.
(function () {
  var t = document.querySelector('.hero .term');
  if (t && t.getBoundingClientRect().top >= window.innerHeight) {
    document.documentElement.classList.remove('cv-intro-term');
  }
})();
