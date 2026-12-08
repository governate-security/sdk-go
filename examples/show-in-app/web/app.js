// The portal's page. It asks this website who is signed in, then asks for
// a ticket each time a paper is opened. Nothing on it names the document
// service behind it.

const notes = {
  elsewhere: 'That sign-in did not start here. Sign in again.',
  declined: 'You chose not to sign in.',
  failed: 'Signing in did not work. Sign in again.',
  unavailable: 'Signing in is not available now.',
  ended: 'Your sign-in has ended. Sign in again.',
};

const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c != null));
  return node;
};

// What each document did when last opened, while the page is open.
const state = new Map();
let documents = [];
let current = '';

async function start() {
  const note = new URLSearchParams(location.hash.slice(1)).get('note');
  if (location.hash) history.replaceState(null, '', location.pathname);
  const session = await (await fetch('/api/session')).json();
  document.querySelectorAll('[data-name]').forEach((n) => (n.textContent = session.name));
  document.title = session.name;
  if (!session.person) return showSignIn(note);
  $('email').textContent = session.person.email;
  $('avatar').textContent = session.person.email.slice(0, 1);
  documents = session.documents;
  await loadEmbed(session.governate);
  $('app').hidden = false;
  drawList();
}

function showSignIn(note) {
  $('app').hidden = true;
  $('signin').hidden = false;
  $('note').hidden = !notes[note];
  $('note').textContent = notes[note] || '';
}

// The element that shows a paper, from the document service.
function loadEmbed(address) {
  return new Promise((resolve) => {
    const s = el('script', { src: `${address}/embed.js` });
    s.onload = s.onerror = resolve;
    document.head.append(s);
  });
}

function drawList() {
  $('docs').replaceChildren(...documents.map((d) => {
    const s = state.get(d.id);
    const word = !s ? 'Not opened' : s.ok ? 'Opened' : 'No access';
    const tone = !s ? '' : s.ok ? 'good' : 'bad';
    return el('li', {},
      el('button', { class: `doc${d.id === current ? ' current' : ''}`, onclick: () => open(d) },
        el('span', { class: 'title' }, d.title),
        el('span', { class: `pill ${tone}` }, word)));
  }));
}

async function open(d) {
  current = d.id;
  drawList();
  $('pane').replaceChildren(el('p', { class: 'waiting' }, `Opening ${d.title}…`));
  const res = await fetch('/api/open', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: d.id }),
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) return showSignIn('ended');
  if (current !== d.id) return; // another was chosen meanwhile
  if (!res.ok) {
    state.set(d.id, { ok: false });
    drawList();
    const lock = el('div', { class: 'lock' });
    lock.innerHTML = '<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path fill="currentColor" d="M12 2a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5Zm-3 8V7a3 3 0 1 1 6 0v3H9Z"/></svg>';
    $('pane').replaceChildren(el('div', { class: 'denied' }, lock,
      el('h2', {}, `${d.title} isn't available to you`),
      el('p', { class: 'why' }, body.error || 'Access was refused.'),
      el('p', {}, 'If it was just shared with you, try again.'),
      el('button', { class: 'primary', onclick: () => open(d) }, 'Try again')));
    return;
  }
  state.set(d.id, { ok: true });
  drawList();
  const file = el('governate-file', { ticket: body.ticket, title: d.title, class: 'file' });
  $('pane').replaceChildren(
    el('div', { class: 'pane-bar' }, el('h2', {}, d.title),
      el('button', { class: 'ghost', onclick: () => open(d) }, 'Reload')),
    file);
}

start();
