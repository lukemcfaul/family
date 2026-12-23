// Opens the website with the password. Everything else in this folder is encrypted.
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id), at = document.body.dataset;
  const say = (text, bad) => { $('say').textContent = text; $('say').className = bad ? 'bad' : ''; };
  const waiting = new Map(), raw = new Map();
  window.__put = (name, text) => { const w = waiting.get(name); waiting.delete(name); if (w) w(Uint8Array.from(atob(text), (c) => c.charCodeAt(0))); };
  const fetchFile = (name) => {
    if (!raw.has(name)) raw.set(name, new Promise((yes, no) => {
      const s = document.createElement('script');
      waiting.set(name, yes);
      s.onload = () => s.remove();
      s.onerror = () => { s.remove(); raw.delete(name); no(new Error('missing')); };
      s.src = `${name}.js`; document.head.append(s);
    }));
    return raw.get(name);
  };
  const unseal = async (name, key) => {
    const b = await fetchFile(name);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12), additionalData: new TextEncoder().encode(name) }, key, b.slice(12));
  };
  async function makeKey(password) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    const salt = Uint8Array.from(atob(at.salt), (c) => c.charCodeAt(0));
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: Number(at.rounds) }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }
  // "Remember me" keeps a key that this browser can use but not read out. The password itself is not kept.
  const store = (mode, act) => new Promise((yes) => {
    try {
      const open = indexedDB.open('site-key', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('keys');
      open.onerror = () => yes(null);
      open.onsuccess = () => { const db = open.result, t = db.transaction('keys', mode), r = act(t.objectStore('keys')); t.oncomplete = () => { db.close(); yes(r.result); }; t.onerror = () => { db.close(); yes(null); }; };
    } catch { yes(null); }
  });
  const slot = location.pathname;

  async function enter(key) {
    const site = JSON.parse(new TextDecoder().decode(await unseal(at.main, key)));
    raw.delete(at.main);
    const files = new Map();
    const pictureFile = (name) => { if (!files.has(name)) files.set(name, unseal(name, key).then((b) => { raw.delete(name); return b; })); return files.get(name); };
    const load = async (img, [name, from, length]) => {
      try {
        const url = URL.createObjectURL(new Blob([new Uint8Array(await pictureFile(name), from, length)], { type: 'image/jpeg' }));
        img.addEventListener('load', () => URL.revokeObjectURL(url), { once: true }); img.src = url;
      } catch { img.dispatchEvent(new Event('error')); }
    };
    const wanted = new WeakMap();
    const watch = new IntersectionObserver((list) => { for (const x of list) if (x.isIntersecting) { watch.unobserve(x.target); load(x.target, wanted.get(x.target)); } }, { rootMargin: '500px' });
    window.FamilyLock = { show: (img, file) => { wanted.set(img, file); watch.observe(img); }, forget: async () => { await store('readwrite', (s) => s.delete(slot)); location.reload(); } };
    document.title = site.title;
    document.head.querySelector('style').textContent = site.css;
    document.body.className = '';
    for (const k of Object.keys(at)) delete at[k];
    document.body.innerHTML = site.body;
    for (const code of site.scripts) await new Promise((yes) => {
      const s = document.createElement('script'), url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
      s.onload = () => { URL.revokeObjectURL(url); s.remove(); yes(); };
      s.src = url; document.body.append(s);
    });
  }

  $('showing').onchange = () => { $('password').type = $('showing').checked ? 'text' : 'password'; };
  $('form').onsubmit = async (e) => {
    e.preventDefault();
    const field = $('password'), keep = $('remember').checked;
    $('enter').disabled = true; say('Opening…');
    let key;
    try {
      key = await makeKey(field.value);
      await unseal(at.main, key);
    } catch (err) {
      $('enter').disabled = false;
      if (err.message === 'missing') return say('Part of the website did not load. Check your connection and try again.', true);
      say('That password isn’t right. Try again.', true); field.select(); field.focus();
      return undefined;
    }
    if (keep) await store('readwrite', (s) => s.put(key, slot));
    return enter(key);
  };
  if (!window.crypto || !crypto.subtle) { $('enter').disabled = true; say('This browser can’t open the website here. Use the https:// address in an up-to-date browser.', true); return; }
  store('readonly', (s) => s.get(slot)).then(async (key) => {
    if (!key) return;
    say('Opening…');
    try { await enter(key); } catch (err) {
      if (err.message === 'missing') return say('Part of the website did not load. Check your connection and reload the page.', true);
      await store('readwrite', (s) => s.delete(slot)); say('The website has been updated. Please type the password again.');
    }
  });
})();
