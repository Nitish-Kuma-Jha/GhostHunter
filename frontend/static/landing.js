'use strict';
/* Authenticated visitors go straight to the dashboard; others see the public page. The API still enforces real authentication. */
(function () {
  let t = null;
  try { t = sessionStorage.getItem('sx_token'); } catch (e) { /* storage blocked: treat as signed out */ }
  if (t) {
    document.querySelectorAll('[data-auth]').forEach(function (a) { a.textContent = 'Open dashboard'; });
    if (!new URLSearchParams(location.search).has('stay')) { location.replace('/app'); }
  }
})();
