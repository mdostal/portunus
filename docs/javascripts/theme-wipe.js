// The docs theme toggle is Material's own palette button. This wraps its change in the dostal-tools motion
// kit's themeWipe so the new palette spreads from the button, as on the landing page. Without this file the
// palette simply switches. Material swaps the header on instant navigation, so the listener sits on the document.
import { themeWipe } from './motion-kit.js';

document.addEventListener(
  'click',
  (event) => {
    const label = event.target.closest?.('label.md-header__button[for^="__palette"]');
    const input = label && document.getElementById(label.getAttribute('for'));
    if (!input || input.checked) return;
    event.preventDefault();
    event.stopPropagation();
    // The wipe snapshots before and after apply, so the palette must change synchronously inside it.
    themeWipe(() => {
      input.checked = true;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }, { from: event });
  },
  true,
);
