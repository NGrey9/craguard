'use strict';

(function () {
  var toggle = document.getElementById('nav-toggle');
  var nav = document.getElementById('primary-nav');

  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      var expanded = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
      nav.classList.toggle('is-open', !expanded);
    });
  }

  var copyButtons = document.querySelectorAll('.copy-btn');
  copyButtons.forEach(function (button) {
    button.addEventListener('click', function () {
      var targetId = button.getAttribute('data-copy-target');
      if (!targetId) return;
      var target = document.getElementById(targetId);
      if (!target) return;
      var text = target.textContent || '';
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        button.textContent = 'Select & Copy';
        return;
      }
      navigator.clipboard
        .writeText(text.trim())
        .then(function () {
          var original = button.getAttribute('data-label') || 'Copy';
          button.textContent = 'Copied';
          window.setTimeout(function () {
            button.textContent = original;
          }, 1800);
        })
        .catch(function () {
          button.textContent = 'Copy Failed';
        });
    });
  });
})();
