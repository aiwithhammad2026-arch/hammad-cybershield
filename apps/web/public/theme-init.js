(function () {
  var key = 'cs-theme';
  var preference = 'dark';
  try {
    var stored = window.localStorage.getItem(key);
    if (stored === 'dark' || stored === 'light' || stored === 'system') {
      preference = stored;
    }
  } catch (_) {
    // localStorage unavailable; fall back to dark.
  }

  var theme = preference;
  if (preference === 'system') {
    try {
      theme = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    } catch (_) {
      theme = 'dark';
    }
  }

  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
})();
