/* İlk boyamadan önce: tema ve dil (kayıtlı tercih; yoksa sistem / tarayıcı ayarı). */
(function () {
  var d = document.documentElement, ls = {};
  try { ls = localStorage; } catch (e) {}
  var th = ls['hpm.theme'];
  if (th !== 'light' && th !== 'dark') th = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  d.dataset.theme = th;
  var lang = ls['hpm.lang'] || (navigator.language || 'en').slice(0, 2).toLowerCase();
  d.lang = lang;
})();
