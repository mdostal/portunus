// Site motion, from the dostal-tools motion kit: the theme spreads from the theme button, cards that start
// below the fold rise into place once, and the allowed lane's last step draws a check after the steps have lit.
// Every effect has a still end state and none runs under prefers-reduced-motion or <html data-motion="reduce">.
// Without this script the page shows the same end state.
import { themeWipe, checkmark, drawCheck, whenVisible, reducedMotion } from './motion-kit.js';

const KEY = 'portunus-theme', root = document.documentElement, order = ['auto', 'light', 'dark'];
const mode = () => root.getAttribute('data-theme') || 'auto';

// <picture> sources switch on the OS setting; the theme button can overrule it, so the dark source follows the button.
const darkSources = [...document.querySelectorAll('picture source[media*="prefers-color-scheme: dark"]')];
darkSources.forEach((s) => { s.dataset.media = s.getAttribute('media'); });
const syncPictures = () => darkSources.forEach((s) => s.setAttribute('media', { dark: 'all', light: 'not all' }[mode()] || s.dataset.media));
syncPictures();

document.querySelectorAll('[data-theme-btn]').forEach((btn) => {
  const label = (m) => { btn.querySelector('.lbl') && (btn.querySelector('.lbl').textContent = `Theme: ${m}`); btn.setAttribute('aria-label', `Colour theme: ${m}. Change theme`); };
  label(mode());
  btn.addEventListener('click', (event) => {
    const next = order[(order.indexOf(mode()) + 1) % order.length];
    // apply must change the theme synchronously: the wipe snapshots before and after it.
    themeWipe(() => { next === 'auto' ? root.removeAttribute('data-theme') : root.setAttribute('data-theme', next); syncPictures(); }, { from: event });
    try { next === 'auto' ? localStorage.removeItem(KEY) : localStorage.setItem(KEY, next); } catch {}
    label(next);
  });
});

const still = reducedMotion();

// The allowed lane passed: its last step gets the kit's checkmark, drawn once when the lane is on screen,
// after the lane's steps have lit (they run 260 ms apart).
document.querySelectorAll('[data-check]').forEach((slot) => {
  const mark = checkmark();
  if (slot.className) mark.classList.add(...slot.className.split(/\s+/).filter(Boolean));
  slot.replaceWith(mark);
  whenVisible(mark, () => setTimeout(() => drawCheck(mark), still ? 0 : 1100), { threshold: 0.6 });
});

// Scroll reveal: only the cards that start below the fold, so nothing on the first screen ever blinks out.
if (!still) {
  const below = [...document.querySelectorAll('.card')].filter((el) => el.getBoundingClientRect().top > innerHeight);
  below.forEach((el, i) => { el.style.transitionDelay = `${(i % 3) * 60}ms`; el.classList.add('rv-wait'); });
  below.forEach((el) => whenVisible(el, () => el.classList.replace('rv-wait', 'rv-in'), { threshold: 0.15 }));
  addEventListener('beforeprint', () => below.forEach((el) => el.classList.remove('rv-wait')));
}
