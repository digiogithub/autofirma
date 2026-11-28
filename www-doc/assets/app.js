// Marketing site behaviour: menu, tabs, scroll reveals, tagline words, OS hint, copy buttons.
(() => {
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // Mobile menu with staggered links (60ms steps, capped at 400ms).
  const toggle = document.querySelector('.menu-toggle');
  const menu = document.getElementById('mobile-menu');
  if (toggle && menu) {
    menu.querySelectorAll('li').forEach((li, i) => {
      li.style.transitionDelay = `${Math.min(i * 60, 400)}ms`;
    });
    const setOpen = (open) => {
      document.body.classList.toggle('menu-open', open);
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', open ? 'Cerrar menú' : 'Abrir menú');
    };
    toggle.addEventListener('click', () => setOpen(!document.body.classList.contains('menu-open')));
    menu.addEventListener('click', (e) => { if (e.target.closest('a')) setOpen(false); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setOpen(false); });
  }

  // Scroll reveals, once per element.
  const reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
      });
    }, { rootMargin: '0px 0px -10% 0px' });
    reveals.forEach((el) => io.observe(el));
  } else {
    reveals.forEach((el) => el.classList.add('in'));
  }

  // Tagline: each word lights up as it crosses a line at 65% of the viewport.
  document.querySelectorAll('[data-words]').forEach((p) => {
    const words = p.textContent.trim().split(/\s+/);
    p.textContent = '';
    words.forEach((w, i) => {
      const s = document.createElement('span');
      s.className = 'w';
      s.textContent = w;
      p.appendChild(s);
      if (i < words.length - 1) p.appendChild(document.createTextNode(' '));
    });
    const spans = p.querySelectorAll('.w');
    if (reduce || !('IntersectionObserver' in window)) { spans.forEach((s) => s.classList.add('on')); return; }
    const wio = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (e.isIntersecting) { e.target.classList.add('on'); wio.unobserve(e.target); }
      });
    }, { rootMargin: '0px 0px -35% 0px', threshold: 1 });
    spans.forEach((s) => wio.observe(s));
  });

  // Current section in the navigation.
  const links = [...document.querySelectorAll('.nav-links a')];
  const sections = links.map((a) => document.querySelector(a.getAttribute('href'))).filter(Boolean);
  if ('IntersectionObserver' in window && sections.length) {
    const nio = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        links.forEach((a) => a.toggleAttribute('aria-current', a.getAttribute('href') === `#${e.target.id}`));
        links.forEach((a) => { if (a.hasAttribute('aria-current')) a.setAttribute('aria-current', 'true'); });
      });
    }, { rootMargin: '-45% 0px -50% 0px' });
    sections.forEach((s) => nio.observe(s));
  }

  // Tabs (keyboard: arrows, Home, End).
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const select = (tab) => {
    tabs.forEach((t) => {
      const on = t === tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
    });
    tab.focus();
  };
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(t));
    t.addEventListener('keydown', (e) => {
      const keys = { ArrowDown: i + 1, ArrowRight: i + 1, ArrowUp: i - 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 };
      if (e.key in keys) { e.preventDefault(); select(tabs[(keys[e.key] + tabs.length) % tabs.length]); }
    });
  });

  // Highlight the visitor's operating system.
  const ua = navigator.userAgent;
  const os = /Windows/.test(ua) ? 'windows' : /Mac OS X|Macintosh/.test(ua) ? 'mac' : /Linux|X11/.test(ua) && !/Android/.test(ua) ? 'linux' : null;
  const names = { linux: 'Linux', windows: 'Windows', mac: 'macOS' };
  if (os) {
    const card = document.querySelector(`.dl[data-os="${os}"]`);
    if (card) card.classList.add('current');
    const cta = document.querySelector('#hero-cta span');
    if (cta) cta.textContent = os === 'linux' ? 'Descargar para Linux' : `Ver descargas para ${names[os]}`;
  }

  // Copy buttons.
  document.querySelectorAll('[data-copy]').forEach((b) => {
    b.addEventListener('click', async () => {
      const text = document.getElementById(b.dataset.copy).textContent;
      try {
        await navigator.clipboard.writeText(text);
        b.textContent = 'Copiado';
      } catch {
        b.textContent = 'No se pudo copiar. Selecciona el texto.';
      }
      setTimeout(() => { b.textContent = 'Copiar comando'; }, 2400);
    });
  });
})();
