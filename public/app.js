// Encrypted Group Chat — browser client
//
// The room password is turned into an AES-256-GCM key with PBKDF2 *in this
// browser*. Every message (author name + text) is encrypted before it leaves
// the device, so the Worker/Durable Object only ever stores ciphertext.
//
// The password is POSTed once to /api/login over HTTPS purely for
// authentication (the Worker compares SHA-256 digests). No endpoint ever
// returns the password back to the client.
//
// TRANSPORT
//   New messages arrive by WebSocket push (/api/ws) — no polling. The server
//   assigns every message a monotonic `seq` and a UUID `id`; this client uses
//   those keys to recognise new messages instead of comparing array lengths.
//
// EVERYTHING WITH USER CONTENT IS CIPHERTEXT
//   · messages   { n: name, m: text, r?: { id, n, s } }  (r = reply reference)
//   · hello      { k: 'hello',  n: name }   → who is online (ephemeral WS frame)
//   · typing     { k: 'typing', n: name }   → "X is typing…" (ephemeral WS frame)
//   All three are AES-256-GCM encrypted with the room key before they leave the
//   browser. The Durable Object only relays them with a random socket id.
//   Search, the links list, mention highlighting, Markdown and export all run
//   on decrypted data in this browser — nothing is sent back to the server.

const APP_SALT = new TextEncoder().encode('encrypted-group-chat/v1');
const PBKDF2_ITERATIONS = 200000;
const IV_BYTES = 12;
const NAME_KEY = 'egc.displayName';
const THEME_KEY = 'egc.theme';
const HEARTBEAT_MS = 30000; // keeps the socket honest without flooding requests
const MAX_TRACKED_IDS = 2000; // bounded de-duplication window
const GROUP_WINDOW_MS = 5 * 60 * 1000; // same author within this window → grouped
const COUNTER_LIMIT = 3200; // show the character counter near the cap
const MAX_TEXTAREA_H = 160;
const HISTORY_LIMIT = 500; // mirrors the server's retained window
const TYPING_SEND_MS = 3000; // send at most one typing frame per 3 s
const TYPING_TTL_MS = 5000; // a typing indicator expires after ~5 s
const MAX_CIPHERTEXT = 16384; // server-side cap (base64 chars)
const SNIPPET_LEN = 60; // reply quote snippet length
const DESKTOP_MQ = '(min-width: 1200px)';
const PANEL_KEYS = { 'room-panel': 'egc.panel.left', 'side-panel': 'egc.panel.right' };
const NOTIFY_KEY = 'egc.notify';
const BASE_TITLE = document.title;

let cryptoKey = null; // AES-GCM CryptoKey, memory only — never persisted
let displayName = '';
let sending = false;

let socket = null;
let reconnectTimer = null;
let heartbeatTimer = null;
let reconnectDelay = 1000;

// Cursor into the server's message sequence. `seq` is the exact catch-up key,
// `id` is the stable de-duplication key.
let lastSeq = 0;
let lastTs = 0;
const seenIds = new Set();
const seenOrder = [];

// Rendering state
let lastRender = null; // { day, author, ts } — drives grouping + day separators
let userScrolledUp = false; // true when the reader scrolled away from the tail
let unread = 0;
let scrollScheduled = false;
let connState = { label: 'connecting', kind: '' };

// Decrypted msgHistory (memory only): id → entry. Drives search, links, export.
const msgHistory = new Map();
let historyLoaded = false;

// Presence + typing, keyed by the server's random socket id.
let mySid = null;
let onlineCount = 0;
const members = new Map(); // sid → name (decrypted from hello frames)
const typingBy = new Map(); // sid → { name, until }
let typingTimer = null;
let lastTypingSent = 0;

let replyTo = null; // { id, n, s }
let sessionStart = 0; // messages older than this never count as "unread"
let titleUnread = 0;
let searchTimer = null;
let sheetOpenedBy = null; // which panel was opened transiently (sheet / shortcut)

const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------------------
// theme — applied before the first paint so there is no flash
// ---------------------------------------------------------------------------
(function initTheme() {
	try {
		const stored = localStorage.getItem(THEME_KEY);
		if (stored === 'light' || stored === 'dark') document.documentElement.dataset.theme = stored;
	} catch {
		/* storage blocked — follow the OS preference */
	}
})();

function toggleTheme() {
	const root = document.documentElement;
	const current = root.dataset.theme;
	const systemDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
	// Without an explicit choice, the first click flips away from the OS theme.
	const next = current ? (current === 'light' ? 'dark' : 'light') : systemDark ? 'light' : 'dark';
	root.dataset.theme = next;
	try {
		localStorage.setItem(THEME_KEY, next);
	} catch {
		/* storage blocked — the theme still applies for this session */
	}
}

// ---------------------------------------------------------------------------
// crypto
// ---------------------------------------------------------------------------

async function deriveKey(password) {
	const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
	return crypto.subtle.deriveKey(
		{ name: 'PBKDF2', salt: APP_SALT, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
		material,
		{ name: 'AES-GCM', length: 256 },
		false,
		['encrypt', 'decrypt']
	);
}

function bytesToBase64(bytes) {
	let binary = '';
	const chunk = 0x8000;
	for (let i = 0; i < bytes.length; i += chunk) {
		binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
	}
	return btoa(binary);
}

function base64ToBytes(b64) {
	const binary = atob(b64);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

async function encryptPayload(payload) {
	const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
	const plaintext = new TextEncoder().encode(JSON.stringify(payload));
	const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, plaintext);
	const packed = new Uint8Array(iv.length + ciphertext.byteLength);
	packed.set(iv, 0);
	packed.set(new Uint8Array(ciphertext), iv.length);
	return bytesToBase64(packed);
}

async function decryptPayload(b64) {
	const packed = base64ToBytes(b64);
	const iv = packed.subarray(0, IV_BYTES);
	const ciphertext = packed.subarray(IV_BYTES);
	const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, ciphertext);
	return JSON.parse(new TextDecoder().decode(plaintext));
}

// ---------------------------------------------------------------------------
// api
// ---------------------------------------------------------------------------

async function api(path, options = {}) {
	const res = await fetch(path, { credentials: 'same-origin', ...options });
	let body = {};
	try {
		body = await res.json();
	} catch {
		/* non-JSON response */
	}
	return { status: res.status, ok: res.ok, body };
}

const postJson = (path, payload) =>
	api(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

function el(tag, className, text) {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

function icon(name) {
	const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
	svg.setAttribute('class', 'icon');
	svg.setAttribute('aria-hidden', 'true');
	const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
	use.setAttribute('href', `#${name}`);
	svg.appendChild(use);
	return svg;
}

function str(value, max) {
	return typeof value === 'string' ? Array.from(value).slice(0, max).join('') : '';
}

function snippetOf(text, max = SNIPPET_LEN) {
	const flat = String(text || '').replace(/\s+/g, ' ').trim();
	const chars = Array.from(flat);
	return chars.length > max ? chars.slice(0, max).join('') + '…' : flat;
}

function escapeRe(s) {
	return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function pad(n) {
	return String(n).padStart(2, '0');
}

function stamp(ts) {
	const d = new Date(ts);
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function prefersReducedMotion() {
	return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function setLoginStatus(message, kind = '') {
	const el = $('login-status');
	el.textContent = message || '';
	el.className = `status ${kind}`.trim();
}

function setConnState(label, kind = '') {
	connState = { label, kind };
	$('conn-text').textContent = label;
	$('conn-state').className = `pill ${kind}`.trim();
}

// Briefly show a transient state (e.g. "send failed") then fall back.
function flashConnState(label, kind, ms = 2600) {
	const prev = connState;
	setConnState(label, kind);
	setTimeout(() => {
		if (connState.label === label) setConnState(prev.label, prev.kind);
	}, ms);
}

function updateOnline(n) {
	const el = $('online-count');
	if (typeof n !== 'number' || n < 0) {
		el.textContent = '—';
		return;
	}
	// Counts live connections (one per open tab), not deduplicated people.
	el.textContent = n === 1 ? '1 online' : `${n} online`;
}

function initials(name) {
	const parts = String(name).trim().split(/\s+/).filter(Boolean);
	if (!parts.length) return '?';
	if (parts.length === 1) return Array.from(parts[0]).slice(0, 2).join('').toUpperCase();
	const first = Array.from(parts[0])[0] || '';
	const last = Array.from(parts[parts.length - 1])[0] || '';
	return (first + last).toUpperCase();
}

// Stable per-name colour so the same person always gets the same avatar hue.
function hueOf(name) {
	let h = 0;
	for (const ch of String(name)) h = (h * 31 + (ch.codePointAt(0) || 0)) % 9973;
	return h % 6;
}

function dayKey(ts) {
	const d = new Date(ts);
	return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
}

function dayLabel(ts) {
	const d = new Date(ts);
	const now = new Date();
	const yesterday = new Date(now.getTime() - 86400000);
	if (dayKey(ts) === dayKey(now.getTime())) return 'Today';
	if (dayKey(ts) === dayKey(yesterday.getTime())) return 'Yesterday';
	const opts = { month: 'short', day: 'numeric' };
	if (d.getFullYear() !== now.getFullYear()) opts.year = 'numeric';
	return d.toLocaleDateString([], opts);
}

function timeLabel(ts) {
	return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function shortWhen(ts) {
	return `${dayLabel(ts)} ${timeLabel(ts)}`;
}

// ---------------------------------------------------------------------------
// links + safe Markdown
// ---------------------------------------------------------------------------
//
// Rendering never uses innerHTML: every piece of decrypted text becomes a DOM
// text node (or the textContent of an element we created), so markup inside a
// message is displayed literally and can never execute. Links are limited to
// http(s) and always open with rel="noopener noreferrer".

const URL_SRC = 'https?:\\/\\/[^\\s<>"\'`\\u3000-\\u303f\\uff01-\\uff0f\\uff1a-\\uff20]+';
const TRAILING_PUNCT = /[.,;:!?'"\]}>]+$/;

function cleanUrl(raw) {
	let url = raw.replace(TRAILING_PUNCT, '');
	// drop an unbalanced closing paren: "(see https://x.y/a)" → "https://x.y/a"
	while (url.endsWith(')') && (url.match(/\(/g) || []).length < (url.match(/\)/g) || []).length) {
		url = url.slice(0, -1).replace(TRAILING_PUNCT, '');
	}
	return url;
}

function safeHref(url) {
	try {
		const u = new URL(url);
		return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
	} catch {
		return null;
	}
}

function extractUrls(text) {
	const out = [];
	const re = new RegExp(URL_SRC, 'gi');
	let m;
	while ((m = re.exec(String(text || '')))) {
		const url = cleanUrl(m[0]);
		if (safeHref(url)) out.push(url);
	}
	return out;
}

function linkNode(url) {
	const a = el('a', 'md-link', url);
	a.href = safeHref(url);
	a.target = '_blank';
	a.rel = 'noopener noreferrer';
	return a;
}

// "@name" for the current user, with a boundary check so "@Al" is not found
// inside "@Alice".
function mentionRanges(text) {
	const ranges = [];
	if (!displayName) return ranges;
	const re = new RegExp(`@${escapeRe(displayName)}`, 'giu');
	let m;
	while ((m = re.exec(text))) {
		const next = text.slice(re.lastIndex, re.lastIndex + 2);
		if (next && /^[\p{L}\p{N}_]/u.test(next)) continue;
		ranges.push([m.index, re.lastIndex]);
	}
	return ranges;
}

function mentionsMe(text) {
	return mentionRanges(String(text || '')).length > 0;
}

function pushText(parent, text) {
	if (!text) return;
	let last = 0;
	for (const [a, b] of mentionRanges(text)) {
		if (a > last) parent.appendChild(document.createTextNode(text.slice(last, a)));
		parent.appendChild(el('span', 'mention', text.slice(a, b)));
		last = b;
	}
	if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
}

// groups: 1 inline code, 2 bold, 3 *italic*, 4 _italic_, 5 url
const INLINE_SRC =
	'`([^`\\n]+)`' +
	'|\\*\\*(?=\\S)([\\s\\S]*?\\S)\\*\\*' +
	'|\\*(?=[^\\s*])([^*\\n]*?[^\\s*])\\*' +
	'|_(?=[^\\s_])([^_\\n]*?[^\\s_])_' +
	`|(${URL_SRC})`;
const WORDISH = /[\p{L}\p{N}]/u;

function renderInline(text, parent, depth = 0) {
	if (depth > 3) {
		pushText(parent, text);
		return;
	}
	const re = new RegExp(INLINE_SRC, 'giu');
	let last = 0;
	let m;
	while ((m = re.exec(text))) {
		const start = m.index;
		let node = null;
		let end = re.lastIndex;

		if (m[1] !== undefined) {
			node = el('code', 'md-code', m[1]);
		} else if (m[2] !== undefined) {
			node = el('strong');
			renderInline(m[2], node, depth + 1);
		} else if (m[3] !== undefined) {
			node = el('em');
			renderInline(m[3], node, depth + 1);
		} else if (m[4] !== undefined) {
			// snake_case_words are not italics
			const prev = text[start - 1];
			const next = text[end];
			if ((prev && WORDISH.test(prev)) || (next && WORDISH.test(next))) {
				re.lastIndex = start + 1;
				continue;
			}
			node = el('em');
			renderInline(m[4], node, depth + 1);
		} else if (m[5] !== undefined) {
			const url = cleanUrl(m[5]);
			if (!safeHref(url)) {
				re.lastIndex = start + 1;
				continue;
			}
			node = linkNode(url);
			end = start + url.length;
			re.lastIndex = end;
		}

		pushText(parent, text.slice(last, start));
		parent.appendChild(node);
		last = end;
	}
	pushText(parent, text.slice(last));
}

function renderMarkdown(text, parent) {
	const re = /```(?:[\w+#.-]*\n)?([\s\S]*?)```/g;
	let last = 0;
	let m;
	while ((m = re.exec(text))) {
		if (m.index > last) renderInline(trimBlockEdge(text.slice(last, m.index)), parent);
		const pre = el('pre', 'md-pre');
		pre.appendChild(el('code', '', m[1].replace(/\n$/, '')));
		parent.appendChild(pre);
		last = re.lastIndex;
	}
	if (last < text.length) renderInline(last ? trimBlockEdge(text.slice(last)) : text, parent);
}

// A code block is a block element, so the newline right before/after it would
// otherwise render as an extra blank line inside a pre-wrap bubble.
function trimBlockEdge(s) {
	return s.replace(/^\n/, '').replace(/\n$/, '');
}

// ---------------------------------------------------------------------------
// message rendering
// ---------------------------------------------------------------------------

function clearEmptyState() {
	const box = $('messages');
	const empty = box.querySelector('.empty');
	if (empty) empty.remove();
}

function renderEmpty() {
	const box = $('messages');
	box.textContent = '';
	box.appendChild($('tpl-empty').content.cloneNode(true));
}

function isAtBottom() {
	const box = $('messages');
	return box.scrollHeight - box.scrollTop - box.clientHeight < 48;
}

function scheduleScroll() {
	const box = $('messages');
	// Scroll immediately: requestAnimationFrame is throttled in background
	// tabs, which would otherwise leave the reader stranded mid-msgHistory.
	box.scrollTop = box.scrollHeight;
	if (scrollScheduled) return;
	scrollScheduled = true;
	requestAnimationFrame(() => {
		scrollScheduled = false;
		box.scrollTop = box.scrollHeight;
	});
}

function bumpUnread() {
	unread += 1;
	updateJump();
}

function updateJump() {
	const btn = $('jump-latest');
	if (unread > 0) {
		btn.classList.remove('hidden');
		$('unread-label').textContent = unread > 99 ? '99+ new' : `${unread} new`;
	} else {
		btn.classList.add('hidden');
	}
}

function daySeparator(label) {
	const sep = document.createElement('div');
	sep.className = 'day-sep';
	const span = document.createElement('span');
	span.textContent = label;
	sep.appendChild(span);
	return sep;
}

function quoteNode(r) {
	const q = el('button', 'quote');
	q.type = 'button';
	q.title = 'Jump to the original message';
	q.appendChild(el('span', 'quote-name', r.n));
	q.appendChild(el('span', 'quote-text', r.s || '…'));
	q.addEventListener('click', (e) => {
		e.stopPropagation();
		jumpTo(r.id);
	});
	return q;
}

function messageRow(entry, grouped) {
	const { id, n: author, m: text, t: ts, mine, r, error } = entry;
	const row = document.createElement('div');
	row.className = `row${mine ? ' mine' : ''}${grouped ? ' grouped' : ''}`;
	if (id) row.dataset.id = id;
	if (!mine && !error && mentionsMe(text)) row.classList.add('mentions-me');

	// Grouped messages drop the avatar, but the grid keeps the text aligned.
	if (!grouped) {
		const avatar = document.createElement('div');
		avatar.className = `avatar hue-${hueOf(author)}`;
		avatar.textContent = initials(author);
		avatar.setAttribute('aria-hidden', 'true');
		row.appendChild(avatar);
	}

	const wrap = document.createElement('div');
	wrap.className = 'msg-wrap';

	if (!grouped) {
		const head = document.createElement('div');
		head.className = 'msg-head';

		const name = document.createElement('span');
		name.className = 'msg-name';
		name.textContent = author;

		const time = document.createElement('time');
		time.className = 'msg-time';
		const d = new Date(ts);
		time.dateTime = d.toISOString();
		time.textContent = timeLabel(ts);
		time.title = d.toLocaleString();

		head.append(name, time);
		wrap.appendChild(head);
	}

	const bubbleWrap = document.createElement('div');
	bubbleWrap.className = 'bubble-wrap';

	const bubble = document.createElement('div');
	bubble.className = 'bubble';
	if (r) bubble.appendChild(quoteNode(r));
	const body = el('div', 'md');
	if (error) body.textContent = text;
	else renderMarkdown(text, body); // DOM nodes + textContent only, never innerHTML
	bubble.appendChild(body);
	bubbleWrap.appendChild(bubble);

	if (!error) {
		const actions = $('tpl-actions').content.firstElementChild.cloneNode(true);
		const copy = actions.querySelector('.copy-btn');
		copy.addEventListener('click', () => copyMessage(text, copy));
		actions.querySelector('.reply-btn').addEventListener('click', () => startReply(entry));
		bubbleWrap.appendChild(actions);

		// Touch screens have no hover: tapping a bubble reveals its actions.
		bubble.addEventListener('click', (e) => {
			if (!window.matchMedia('(max-width: 640px)').matches) return;
			if (e.target.closest('a, button')) return;
			const open = row.classList.contains('show-actions');
			for (const other of $('messages').querySelectorAll('.row.show-actions')) other.classList.remove('show-actions');
			row.classList.toggle('show-actions', !open);
		});
	}

	wrap.appendChild(bubbleWrap);
	row.appendChild(wrap);
	return row;
}

async function copyMessage(text, btn) {
	try {
		await navigator.clipboard.writeText(text);
		const use = btn.querySelector('use');
		if (use) use.setAttribute('href', '#i-check');
		btn.classList.add('done');
		setTimeout(() => {
			if (use) use.setAttribute('href', '#i-copy');
			btn.classList.remove('done');
		}, 1400);
	} catch {
		flashConnState('copy failed', 'error');
	}
}

function renderEntry(entry, { silent = false } = {}) {
	const ts = entry.t;
	const author = entry.n;
	const day = dayKey(ts);

	const box = $('messages');
	clearEmptyState();

	if (!lastRender || lastRender.day !== day) {
		box.appendChild(daySeparator(dayLabel(ts)));
		lastRender = { day, author: null, ts: 0 };
	}
	const grouped = !entry.error && lastRender.author === author && Math.abs(ts - lastRender.ts) < GROUP_WINDOW_MS;

	box.appendChild(messageRow(entry, grouped));
	lastRender = { day, author: entry.error ? null : author, ts };

	if (silent) return;
	if (userScrolledUp) bumpUnread();
	else scheduleScroll();
}

// Re-draw the list from the decrypted msgHistory — used when a search result or
// a reply points at a message older than the WebSocket replay window.
function renderAllFromHistory() {
	const box = $('messages');
	box.textContent = '';
	lastRender = null;
	const entries = sortedHistory();
	if (!entries.length) {
		renderEmpty();
		return;
	}
	for (const entry of entries) renderEntry(entry, { silent: true });
}

function findRow(id) {
	return $('messages').querySelector(`.row[data-id="${CSS.escape(id)}"]`);
}

function jumpTo(id) {
	if (typeof id !== 'string' || !id) return;
	let row = findRow(id);
	if (!row && msgHistory.has(id)) {
		renderAllFromHistory();
		row = findRow(id);
	}
	if (!row) {
		flashConnState('message no longer retained', 'error');
		return;
	}
	row.scrollIntoView({ block: 'center', behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
	row.classList.remove('flash');
	void row.offsetWidth; // restart the animation
	row.classList.add('flash');
	setTimeout(() => row.classList.remove('flash'), 1900);
}

// ---------------------------------------------------------------------------
// decrypted msgHistory (search, links, export)
// ---------------------------------------------------------------------------

function toEntry(row, payload) {
	// Encrypted control payloads (hello / typing) carry `k`; a server replaying
	// one of those as a message row must not render as a message.
	if (!payload || typeof payload !== 'object' || payload.k !== undefined) throw new Error('not a message');
	const n = typeof payload.n === 'string' && payload.n ? str(payload.n, 64) : 'anon';
	const m = typeof payload.m === 'string' ? payload.m : '';
	let r = null;
	if (payload.r && typeof payload.r === 'object' && typeof payload.r.id === 'string' && payload.r.id) {
		r = { id: str(payload.r.id, 64), n: str(payload.r.n, 64) || 'anon', s: str(payload.r.s, 200) };
	}
	return { id: row.id, seq: Number(row.seq) || 0, t: Number(row.t) || Date.now(), n, m, r, mine: payload.n === displayName };
}

function errorEntry(row) {
	return {
		id: row.id,
		seq: Number(row.seq) || 0,
		t: Number(row.t) || Date.now(),
		n: '?',
		m: '[could not decrypt — different room password?]',
		r: null,
		mine: false,
		error: true,
	};
}

function sortedHistory() {
	return [...msgHistory.values()].sort((a, b) => a.seq - b.seq || a.t - b.t);
}

function trimHistory() {
	if (msgHistory.size <= HISTORY_LIMIT) return;
	const drop = sortedHistory().slice(0, msgHistory.size - HISTORY_LIMIT);
	for (const e of drop) msgHistory.delete(e.id);
}

function addToHistory(entry) {
	msgHistory.set(entry.id, entry);
	trimHistory();
	scheduleSidebarRefresh();
}

async function loadHistory() {
	const key = cryptoKey;
	let res;
	try {
		res = await api('/api/messages');
	} catch {
		return;
	}
	if (!res.ok || !Array.isArray(res.body?.messages) || cryptoKey !== key) return;
	const rows = res.body.messages.slice(-HISTORY_LIMIT);
	const entries = await Promise.all(rows.map(async (row) => {
		if (!row || typeof row.id !== 'string') return null;
		try {
			return toEntry(row, await decryptPayload(row.c));
		} catch {
			return errorEntry(row);
		}
	}));
	if (cryptoKey !== key) return; // locked meanwhile
	for (const e of entries) if (e && !msgHistory.has(e.id)) msgHistory.set(e.id, e);
	trimHistory();
	historyLoaded = true;
	refreshSidebar();
}

let sidebarTimer = null;
function scheduleSidebarRefresh() {
	clearTimeout(sidebarTimer);
	sidebarTimer = setTimeout(refreshSidebar, 120);
}

function refreshSidebar() {
	clearTimeout(sidebarTimer);
	const n = Math.min(msgHistory.size, HISTORY_LIMIT);
	$('msg-count').textContent = String(n);
	$('msg-meter').style.width = `${(n / HISTORY_LIMIT) * 100}%`;
	refreshSenders();
	refreshLinks();
	runSearch();
}

function refreshSenders() {
	const select = $('filter-sender');
	const current = select.value;
	const names = [...new Set(sortedHistory().filter((e) => !e.error).map((e) => e.n))].sort((a, b) => a.localeCompare(b));
	const existing = [...select.options].slice(1).map((o) => o.value);
	if (existing.length === names.length && existing.every((v, i) => v === names[i])) return;
	select.length = 1;
	for (const name of names) {
		const opt = document.createElement('option');
		opt.value = name;
		opt.textContent = name;
		select.appendChild(opt);
	}
	select.value = names.includes(current) ? current : '';
}

// ---------------------------------------------------------------------------
// search (client-side, over decrypted msgHistory only)
// ---------------------------------------------------------------------------

function highlighted(text, re) {
	const frag = document.createDocumentFragment();
	if (!re) {
		frag.appendChild(document.createTextNode(text));
		return frag;
	}
	let last = 0;
	re.lastIndex = 0;
	let m;
	while ((m = re.exec(text))) {
		if (!m[0]) break;
		if (m.index > last) frag.appendChild(document.createTextNode(text.slice(last, m.index)));
		frag.appendChild(el('mark', '', m[0]));
		last = re.lastIndex;
	}
	if (last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
	return frag;
}

function resultSnippet(text, re) {
	const flat = text.replace(/\s+/g, ' ').trim();
	if (!re) return snippetOf(flat, 140);
	re.lastIndex = 0;
	const m = re.exec(flat);
	const idx = m ? m.index : 0;
	const start = Math.max(0, idx - 40);
	const end = Math.min(flat.length, idx + (m ? m[0].length : 0) + 100);
	return (start > 0 ? '…' : '') + flat.slice(start, end) + (end < flat.length ? '…' : '');
}

function resultItem(entry, re, { url } = {}) {
	const li = el('li', 'result');
	const btn = el('button', 'result-btn');
	btn.type = 'button';
	const head = el('span', 'result-head');
	const who = el('span', `result-name`, entry.n);
	head.append(who, el('span', 'result-time', shortWhen(entry.t)));
	btn.appendChild(head);
	const body = el('span', 'result-text');
	if (url) {
		body.classList.add('result-url');
		body.textContent = url.replace(/^https?:\/\//, '');
	} else {
		body.appendChild(highlighted(resultSnippet(entry.m, re), re));
	}
	btn.appendChild(body);
	btn.addEventListener('click', () => {
		if (!isDesktop()) closePanel('side-panel');
		jumpTo(entry.id);
	});
	li.appendChild(btn);
	if (url) {
		const open = el('a', 'result-open');
		open.href = safeHref(url);
		open.target = '_blank';
		open.rel = 'noopener noreferrer';
		open.title = 'Open link in a new tab';
		open.setAttribute('aria-label', 'Open link in a new tab');
		open.appendChild(icon('i-external'));
		li.appendChild(open);
	}
	return li;
}

function runSearch() {
	const raw = $('search-input').value.trim();
	const sender = $('filter-sender').value;
	const linksOnly = $('filter-links').checked;
	const from = $('filter-from').value;
	const to = $('filter-to').value;
	const list = $('search-results');
	const status = $('search-status');
	list.textContent = '';

	const total = [...msgHistory.values()].filter((e) => !e.error).length;
	if (!raw && !sender && !linksOnly && !from && !to) {
		status.textContent = historyLoaded || total
			? `Search ${total} decrypted message${total === 1 ? '' : 's'} — nothing leaves this browser.`
			: 'Decrypting history…';
		return;
	}

	const re = raw ? new RegExp(escapeRe(raw), 'giu') : null;
	const fromTs = from ? new Date(`${from}T00:00:00`).getTime() : -Infinity;
	const toTs = to ? new Date(`${to}T23:59:59.999`).getTime() : Infinity;

	const results = sortedHistory().filter((e) => {
		if (e.error) return false;
		if (sender && e.n !== sender) return false;
		if (e.t < fromTs || e.t > toTs) return false;
		if (linksOnly && !extractUrls(e.m).length) return false;
		if (re) {
			re.lastIndex = 0;
			if (!re.test(e.m)) return false;
		}
		return true;
	}).reverse();

	const shown = results.slice(0, 200);
	status.textContent = results.length
		? `${results.length} result${results.length === 1 ? '' : 's'}${results.length > shown.length ? ' — newest 200 shown' : ''}`
		: 'No matches.';
	for (const e of shown) list.appendChild(resultItem(e, re));
}

function refreshLinks() {
	const items = [];
	for (const e of sortedHistory().reverse()) {
		if (e.error) continue;
		for (const url of extractUrls(e.m)) items.push({ url, e });
	}
	$('link-count').textContent = String(items.length);
	const list = $('link-list');
	list.textContent = '';
	$('links-status').textContent = items.length
		? `${items.length} link${items.length === 1 ? '' : 's'}, newest first`
		: 'No links shared yet.';
	for (const { url, e } of items.slice(0, 300)) list.appendChild(resultItem(e, null, { url }));
}

function selectTab(name) {
	const search = name === 'search';
	$('tab-search').classList.toggle('active', search);
	$('tab-links').classList.toggle('active', !search);
	$('tab-search').setAttribute('aria-selected', String(search));
	$('tab-links').setAttribute('aria-selected', String(!search));
	$('pane-search').classList.toggle('hidden', !search);
	$('pane-links').classList.toggle('hidden', search);
}

// ---------------------------------------------------------------------------
// side panels: columns at ≥1200px, sheets below
// ---------------------------------------------------------------------------

const desktopMq = window.matchMedia(DESKTOP_MQ);
const PANELS = ['room-panel', 'side-panel'];
const PANEL_BTN = { 'room-panel': 'info-btn', 'side-panel': 'search-btn' };

function isDesktop() {
	return desktopMq.matches;
}

function panelCollapsed(id) {
	try {
		return localStorage.getItem(PANEL_KEYS[id]) === 'collapsed';
	} catch {
		return false;
	}
}

function savePanelCollapsed(id, collapsed) {
	try {
		localStorage.setItem(PANEL_KEYS[id], collapsed ? 'collapsed' : 'open');
	} catch {
		/* storage blocked — state lasts for this page only */
	}
	$(id).classList.toggle('collapsed', collapsed);
}

function panelVisible(id) {
	return isDesktop() ? !$(id).classList.contains('collapsed') : $(id).classList.contains('open');
}

function applyPanels() {
	const desktop = isDesktop();
	let anySheet = false;
	for (const id of PANELS) {
		const panel = $(id);
		if (desktop) {
			panel.classList.remove('open');
			panel.classList.toggle('collapsed', panelCollapsed(id));
		} else {
			panel.classList.remove('collapsed');
			anySheet = anySheet || panel.classList.contains('open');
		}
		$(PANEL_BTN[id]).setAttribute('aria-expanded', String(panelVisible(id)));
	}
	$('scrim').classList.toggle('hidden', !anySheet);
}

function openPanel(id, { transient = false } = {}) {
	if (isDesktop()) {
		if (panelCollapsed(id)) {
			savePanelCollapsed(id, false);
			sheetOpenedBy = transient ? id : null;
		}
	} else {
		for (const other of PANELS) if (other !== id) $(other).classList.remove('open');
		$(id).classList.add('open');
		sheetOpenedBy = id;
	}
	applyPanels();
}

function closePanel(id) {
	if (isDesktop()) savePanelCollapsed(id, true);
	else $(id).classList.remove('open');
	if (sheetOpenedBy === id) sheetOpenedBy = null;
	applyPanels();
}

function closeSheets() {
	for (const id of PANELS) $(id).classList.remove('open');
	sheetOpenedBy = null;
	applyPanels();
}

function openSearch({ transient = false } = {}) {
	openPanel('side-panel', { transient });
	selectTab('search');
	const input = $('search-input');
	input.focus();
	input.select();
	runSearch();
}

function onSearchButton() {
	if (panelVisible('side-panel') && document.activeElement === $('search-input')) {
		closePanel('side-panel');
		$('message-input').focus();
		return;
	}
	openSearch();
}

// ---------------------------------------------------------------------------
// presence names + typing (encrypted ephemeral frames)
// ---------------------------------------------------------------------------

function sendFrame(frame) {
	if (!socket || socket.readyState !== WebSocket.OPEN) return;
	try {
		socket.send(JSON.stringify(frame));
	} catch {
		/* the close handler takes over */
	}
}

async function sendHello() {
	if (!cryptoKey) return;
	try {
		sendFrame({ type: 'hello', c: await encryptPayload({ k: 'hello', n: displayName }) });
	} catch {
		/* presence names are best-effort */
	}
}

async function sendTyping() {
	const now = Date.now();
	if (!cryptoKey || now - lastTypingSent < TYPING_SEND_MS) return;
	if (!socket || socket.readyState !== WebSocket.OPEN) return;
	lastTypingSent = now;
	try {
		sendFrame({ type: 'typing', c: await encryptPayload({ k: 'typing', n: displayName }) });
	} catch {
		/* best-effort */
	}
}

async function decryptControl(row, kind) {
	if (typeof row.sid !== 'string' || typeof row.c !== 'string' || row.sid === mySid) return null;
	try {
		const p = await decryptPayload(row.c);
		if (p && p.k === kind && typeof p.n === 'string') return str(p.n, 32) || 'anon';
	} catch {
		/* not for us / different password */
	}
	return null;
}

async function handleHello(row) {
	const name = await decryptControl(row, 'hello');
	if (name === null) return;
	members.set(row.sid, name);
	renderPresence();
}

async function handleTyping(row) {
	const name = await decryptControl(row, 'typing');
	if (name === null) return;
	typingBy.set(row.sid, { name, until: Date.now() + TYPING_TTL_MS });
	renderTyping();
}

function renderPresence() {
	updateOnline(onlineCount);
	$('member-count').textContent = String(onlineCount);
	const counts = new Map();
	for (const name of members.values()) counts.set(name, (counts.get(name) || 0) + 1);
	const names = [...counts.keys()].sort((a, b) => {
		if (a === displayName) return -1;
		if (b === displayName) return 1;
		return a.localeCompare(b);
	});
	const list = $('member-list');
	list.textContent = '';
	for (const name of names) {
		const li = el('li', 'member');
		const av = el('span', `avatar avatar-sm hue-${hueOf(name)}`, initials(name));
		av.setAttribute('aria-hidden', 'true');
		const label = el('span', 'member-name', name);
		li.append(av, label);
		if (name === displayName && members.get(mySid) === name) li.appendChild(el('span', 'member-tag', 'you'));
		if (counts.get(name) > 1) li.appendChild(el('span', 'member-tag', `×${counts.get(name)}`));
		list.appendChild(li);
	}
	const unnamed = Math.max(0, onlineCount - members.size);
	const note = $('member-note');
	note.textContent = unnamed ? `+${unnamed} connected without a name (older client)` : '';
	note.classList.toggle('hidden', !unnamed);
}

function renderTyping() {
	clearTimeout(typingTimer);
	const now = Date.now();
	let next = Infinity;
	for (const [sid, t] of typingBy) {
		if (t.until <= now) typingBy.delete(sid);
		else next = Math.min(next, t.until);
	}
	const names = [...new Set([...typingBy.values()].map((t) => t.name))];
	const label = $('typing');
	if (!names.length) label.textContent = '';
	else if (names.length === 1) label.textContent = `${names[0]} is typing…`;
	else if (names.length === 2) label.textContent = `${names[0]} and ${names[1]} are typing…`;
	else label.textContent = 'Several people are typing…';
	label.classList.toggle('hidden', !names.length);
	$('hint').classList.toggle('hidden', names.length > 0);
	if (next !== Infinity) typingTimer = setTimeout(renderTyping, next - now + 50);
}

function clearTypingFor(name) {
	let changed = false;
	for (const [sid, t] of typingBy) {
		if (t.name === name) {
			typingBy.delete(sid);
			changed = true;
		}
	}
	if (changed) renderTyping();
}

// ---------------------------------------------------------------------------
// hidden-tab unread title + optional desktop notification (no content)
// ---------------------------------------------------------------------------

function notifySupported() {
	return 'Notification' in window;
}

function notifyEnabled() {
	if (!notifySupported() || Notification.permission !== 'granted') return false;
	try {
		return localStorage.getItem(NOTIFY_KEY) === '1';
	} catch {
		return false;
	}
}

function renderNotifyBtn() {
	const btn = $('notify-btn');
	if (!notifySupported()) {
		btn.classList.add('hidden');
		return;
	}
	const denied = Notification.permission === 'denied';
	const on = notifyEnabled();
	btn.disabled = denied;
	btn.setAttribute('aria-pressed', String(on));
	btn.classList.toggle('on', on);
	$('notify-text').textContent = denied ? 'Notifications blocked' : on ? 'Notifications on' : 'Enable notifications';
}

async function toggleNotify() {
	if (!notifySupported()) return;
	let next = !notifyEnabled();
	if (next && Notification.permission === 'default') {
		try {
			await Notification.requestPermission();
		} catch {
			/* ignored */
		}
	}
	if (Notification.permission !== 'granted') next = false;
	try {
		localStorage.setItem(NOTIFY_KEY, next ? '1' : '0');
	} catch {
		/* storage blocked */
	}
	renderNotifyBtn();
}

function noteHiddenMessage(entry) {
	if (!document.hidden || entry.mine || entry.t < sessionStart) return;
	titleUnread += 1;
	document.title = `(${titleUnread > 99 ? '99+' : titleUnread}) ${BASE_TITLE}`;
	if (notifyEnabled()) {
		try {
			// Deliberately content-free: the OS notification centre is outside
			// the encrypted boundary, so it never sees names or text.
			new Notification('New message', { tag: 'egc-new-message' });
		} catch {
			/* some platforms only allow notifications from a service worker */
		}
	}
}

function resetTitle() {
	titleUnread = 0;
	document.title = BASE_TITLE;
}

// ---------------------------------------------------------------------------
// export (client-side only)
// ---------------------------------------------------------------------------

function download(content, filename, type) {
	const url = URL.createObjectURL(new Blob([content], { type }));
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.appendChild(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportHistory(kind) {
	const entries = sortedHistory().filter((e) => !e.error);
	if (!entries.length) {
		flashConnState('nothing to export', 'error');
		return;
	}
	const now = new Date();
	const fileStamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
	if (kind === 'json') {
		const data = {
			exported_at: now.toISOString(),
			count: entries.length,
			messages: entries.map((e) => ({
				id: e.id,
				seq: e.seq,
				time: new Date(e.t).toISOString(),
				author: e.n,
				text: e.m,
				reply_to: e.r ? { id: e.r.id, author: e.r.n, snippet: e.r.s } : null,
			})),
		};
		download(JSON.stringify(data, null, 2), `chat-export-${fileStamp}.json`, 'application/json');
		return;
	}
	const lines = [`Encrypted Group Chat — exported ${stamp(now.getTime())} (${entries.length} messages)`, ''];
	for (const e of entries) {
		const [first, ...rest] = e.m.split('\n');
		lines.push(`[${stamp(e.t)}] ${e.n}: ${first}`);
		if (e.r) lines.splice(lines.length - 1, 0, `[${stamp(e.t)}] ${e.n} ↳ replying to ${e.r.n}: "${e.r.s}"`);
		for (const line of rest) lines.push(`    ${line}`);
	}
	download(lines.join('\n') + '\n', `chat-export-${fileStamp}.txt`, 'text/plain;charset=utf-8');
}

// ---------------------------------------------------------------------------
// reply
// ---------------------------------------------------------------------------

function startReply(entry) {
	// the quote is plain text: drop Markdown markers so it reads cleanly
	replyTo = { id: entry.id, n: entry.n, s: snippetOf(entry.m.replace(/```|\*\*|`/g, '')) };
	$('reply-name').textContent = entry.n;
	$('reply-snippet').textContent = replyTo.s;
	$('reply-bar').classList.remove('hidden');
	for (const row of $('messages').querySelectorAll('.row.show-actions')) row.classList.remove('show-actions');
	$('message-input').focus();
}

function cancelReply() {
	replyTo = null;
	$('reply-bar').classList.add('hidden');
}

// ---------------------------------------------------------------------------
// incoming frames
// ---------------------------------------------------------------------------

// A row pushed over the WebSocket, or replayed from msgHistory on connect.
async function handleIncoming(row) {
	if (!row || typeof row !== 'object') return;
	switch (row.type) {
		case 'pong':
			return;
		case 'presence':
			onlineCount = typeof row.online === 'number' ? row.online : 0;
			renderPresence();
			return;
		case 'welcome':
			mySid = typeof row.sid === 'string' ? row.sid : null;
			members.clear();
			typingBy.clear();
			if (mySid) members.set(mySid, displayName);
			renderPresence();
			renderTyping();
			return;
		case 'hello':
			handleHello(row);
			return;
		case 'typing':
			handleTyping(row);
			return;
		case 'leave':
			members.delete(row.sid);
			typingBy.delete(row.sid);
			renderPresence();
			renderTyping();
			return;
		default:
			if (row.type !== undefined) return; // unknown control frame
	}
	if (typeof row.id !== 'string') return;
	if (!markSeen(row.id)) return; // already rendered — the id is the source of truth
	advanceCursor(row);

	let entry;
	try {
		entry = toEntry(row, await decryptPayload(row.c));
	} catch {
		entry = errorEntry(row);
	}
	addToHistory(entry);
	renderEntry(entry);
	if (!entry.error) {
		clearTypingFor(entry.n);
		noteHiddenMessage(entry);
	}
}

// ---------------------------------------------------------------------------
// message bookkeeping
// ---------------------------------------------------------------------------

// Returns true the first time an id is seen, false for duplicates.
function markSeen(id) {
	if (typeof id !== 'string' || !id) return false;
	if (seenIds.has(id)) return false;
	seenIds.add(id);
	seenOrder.push(id);
	if (seenOrder.length > MAX_TRACKED_IDS) {
		const oldest = seenOrder.shift();
		seenIds.delete(oldest);
	}
	return true;
}

function advanceCursor(row) {
	if (Number.isFinite(row.seq) && row.seq > lastSeq) lastSeq = row.seq;
	if (Number.isFinite(row.t) && row.t > lastTs) lastTs = row.t;
}

// ---------------------------------------------------------------------------
// websocket transport
// ---------------------------------------------------------------------------

function connect() {
	if (!cryptoKey) return;
	if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;

	const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
	// `since` lets the server replay only what we missed while disconnected.
	const query = lastSeq > 0 ? `?since=${lastSeq}` : '';

	try {
		socket = new WebSocket(`${proto}//${location.host}/api/ws${query}`);
	} catch {
		scheduleReconnect();
		return;
	}

	socket.onopen = () => {
		setConnState('live', 'live');
		reconnectDelay = 1000;
		startHeartbeat();
		sendHello();
	};

	socket.onmessage = (event) => {
		let row;
		try {
			row = JSON.parse(event.data);
		} catch {
			return;
		}
		handleIncoming(row);
	};

	socket.onclose = () => {
		stopHeartbeat();
		socket = null;
		mySid = null;
		members.clear();
		typingBy.clear();
		renderPresence();
		renderTyping();
		if (!cryptoKey) return;
		setConnState('reconnecting', 'busy');
		scheduleReconnect();
	};

	socket.onerror = () => {
		// onclose always follows; nothing to do here.
	};
}

function scheduleReconnect() {
	clearTimeout(reconnectTimer);
	const delay = reconnectDelay;
	reconnectDelay = Math.min(reconnectDelay * 2, 15000);
	reconnectTimer = setTimeout(async () => {
		if (!cryptoKey) return;
		// A rejected session must not turn into an endless reconnect loop — but a
		// temporarily unreachable server must not log the user out either.
		let session = null;
		try {
			session = await api('/api/session');
		} catch {
			scheduleReconnect();
			return;
		}
		if (!session.body || session.body.ok !== true) {
			lock('Session expired — unlock again.');
			return;
		}
		connect();
	}, delay);
}

function startHeartbeat() {
	stopHeartbeat();
	heartbeatTimer = setInterval(() => sendFrame({ type: 'ping' }), HEARTBEAT_MS);
}

function stopHeartbeat() {
	if (heartbeatTimer) clearInterval(heartbeatTimer);
	heartbeatTimer = null;
}

function closeSocket() {
	clearTimeout(reconnectTimer);
	reconnectTimer = null;
	stopHeartbeat();
	if (socket) {
		try {
			socket.close();
		} catch {
			/* already closing */
		}
	}
	socket = null;
}

function resetRoomState() {
	lastSeq = 0;
	lastTs = 0;
	seenIds.clear();
	seenOrder.length = 0;
	lastRender = null;
	unread = 0;
	userScrolledUp = false;
	msgHistory.clear();
	historyLoaded = false;
	mySid = null;
	onlineCount = 0;
	members.clear();
	typingBy.clear();
	lastTypingSent = 0;
	cancelReply();
	resetTitle();
	$('search-input').value = '';
	$('filter-sender').length = 1;
	$('filter-links').checked = false;
	$('filter-from').value = '';
	$('filter-to').value = '';
	closeSheets();
	refreshSidebar();
	renderPresence();
	renderTyping();
	updateJump();
}

function lock(message) {
	cryptoKey = null;
	closeSocket();
	resetRoomState();
	$('messages').textContent = '';
	show('login');
	$('login-btn').disabled = false;
	$('login-btn-text').textContent = 'Unlock room';
	setConnState('connecting');
	setLoginStatus(message || '', message ? 'error' : '');
}

// ---------------------------------------------------------------------------
// composer
// ---------------------------------------------------------------------------

function autoGrow() {
	const el = $('message-input');
	el.style.height = 'auto';
	el.style.height = Math.min(el.scrollHeight, MAX_TEXTAREA_H) + 'px';
}

function updateCounter() {
	const len = $('message-input').value.length;
	const el = $('char-count');
	el.textContent = len > COUNTER_LIMIT ? `${len} / 4000` : '';
	el.classList.toggle('warn', len > 3800);
}

function updateSendState() {
	$('send-btn').disabled = $('message-input').value.trim() === '';
}

// ---------------------------------------------------------------------------
// flows
// ---------------------------------------------------------------------------

async function handleLogin(event) {
	event.preventDefault();
	if (cryptoKey) return;

	const passwordInput = $('password-input');
	const password = passwordInput.value;
	const name = $('name-input').value.trim().slice(0, 32) || 'anon';
	const button = $('login-btn');

	if (!password) {
		setLoginStatus('Enter the room password.', 'error');
		return;
	}

	button.disabled = true;
	$('login-btn-text').textContent = 'Deriving key…';
	setLoginStatus('', '');

	try {
		const { status, ok, body } = await postJson('/api/login', { password });

		if (!ok) {
			const reasons = {
				invalid_password: 'Wrong password.',
				too_many_attempts: `Too many attempts. Try again in ~${Math.ceil((body.retry_after_seconds || 600) / 60)} min.`,
				server_not_configured: `Server misconfigured. Missing: ${(body.missing || []).join(', ')}.`,
				bad_request: 'Bad request.',
			};
			throw new Error(reasons[body.error] || `Login failed (${status}).`);
		}

		// Key derivation happens only after the server accepts the password.
		cryptoKey = await deriveKey(password);
		displayName = name;
		sessionStorage.setItem(NAME_KEY, displayName);

		// Never keep the password in the DOM or in memory longer than needed.
		passwordInput.value = '';

		resetRoomState();
		sessionStart = Date.now();
		renderEmpty();

		show('chat');
		applyPanels();
		setConnState('connecting');
		connect();
		loadHistory();
		$('message-input').focus();
	} catch (err) {
		setLoginStatus(err.message || 'Login failed.', 'error');
		cryptoKey = null;
	} finally {
		button.disabled = false;
		$('login-btn-text').textContent = 'Unlock room';
	}
}

async function handleSend(event) {
	event.preventDefault();
	if (!cryptoKey || sending) return;

	const input = $('message-input');
	const text = input.value.trim();
	if (!text) return;

	sending = true;
	$('send-btn').disabled = true;

	try {
		const payload = { n: displayName, m: text };
		if (replyTo) payload.r = { ...replyTo };
		let content = await encryptPayload(payload);
		if (content.length > MAX_CIPHERTEXT && payload.r) {
			// a near-limit message keeps the reply link but drops the snippet
			payload.r.s = '';
			content = await encryptPayload(payload);
		}
		const { ok, status, body } = await postJson('/api/messages', { content });

		if (status === 401) {
			lock('Session expired — unlock again.');
			return;
		}
		if (!ok) {
			flashConnState('send failed', 'error');
			return;
		}

		input.value = '';
		cancelReply();
		autoGrow();
		updateCounter();
		updateSendState();

		// The server echoes the stored row back over the WebSocket. If that
		// echo has not arrived yet, render locally — the message id makes the
		// two paths mutually exclusive.
		if (body && typeof body.id === 'string' && markSeen(body.id)) {
			advanceCursor(body);
			const entry = toEntry({ id: body.id, seq: body.seq, t: body.t }, payload);
			addToHistory(entry);
			renderEntry(entry);
		}
	} catch (err) {
		flashConnState('send failed', 'error');
		console.error('send failed', err);
	} finally {
		sending = false;
		updateSendState();
	}
}

async function handleLogout() {
	await postJson('/api/logout', {});
	lock('');
}

// ---------------------------------------------------------------------------
// keyboard
// ---------------------------------------------------------------------------

function onGlobalKey(e) {
	if (!cryptoKey) return;
	if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
		e.preventDefault();
		openSearch({ transient: true });
		return;
	}
	if (e.key !== 'Escape' || e.isComposing) return;

	const active = document.activeElement;
	const inSide = active && $('side-panel').contains(active);
	if (!isDesktop() && (sheetOpenedBy || $('room-panel').classList.contains('open') || $('side-panel').classList.contains('open'))) {
		e.preventDefault();
		const wasSide = $('side-panel').classList.contains('open');
		closeSheets();
		if (wasSide) $('message-input').focus();
		return;
	}
	if (inSide) {
		e.preventDefault();
		// a panel opened by Ctrl/Cmd+K closes again; a pinned one just hands
		// focus back to the composer
		if (sheetOpenedBy === 'side-panel') closePanel('side-panel');
		$('message-input').focus();
		return;
	}
	if (replyTo && active === $('message-input')) {
		e.preventDefault();
		cancelReply();
	}
}

// ---------------------------------------------------------------------------
// boot
// ---------------------------------------------------------------------------

function show(view) {
	$('login-view').classList.toggle('hidden', view !== 'login');
	$('chat-view').classList.toggle('hidden', view !== 'chat');
}

function boot() {
	$('name-input').value = sessionStorage.getItem(NAME_KEY) || '';
	$('login-form').addEventListener('submit', handleLogin);
	$('send-form').addEventListener('submit', handleSend);
	$('logout-btn').addEventListener('click', handleLogout);
	$('theme-btn').addEventListener('click', toggleTheme);
	$('jump-latest').addEventListener('click', () => {
		unread = 0;
		updateJump();
		userScrolledUp = false;
		scheduleScroll();
	});

	const input = $('message-input');
	input.addEventListener('input', () => {
		autoGrow();
		updateCounter();
		updateSendState();
		if (input.value.trim()) sendTyping();
	});
	input.addEventListener('keydown', (e) => {
		// Ignore Enter while an IME is composing — otherwise Chinese/Japanese
		// input would send the message mid-composition.
		if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
			e.preventDefault();
			handleSend(e);
		}
	});

	$('messages').addEventListener('scroll', () => {
		userScrolledUp = !isAtBottom();
		if (!userScrolledUp) {
			unread = 0;
			updateJump();
		}
	});

	// panels, search, links
	$('info-btn').addEventListener('click', () => {
		if (panelVisible('room-panel')) closePanel('room-panel');
		else openPanel('room-panel');
	});
	$('search-btn').addEventListener('click', onSearchButton);
	for (const btn of document.querySelectorAll('[data-close]')) {
		btn.addEventListener('click', () => closePanel(btn.dataset.close));
	}
	$('scrim').addEventListener('click', closeSheets);
	desktopMq.addEventListener('change', () => {
		closeSheets();
		applyPanels();
	});
	$('tab-search').addEventListener('click', () => selectTab('search'));
	$('tab-links').addEventListener('click', () => selectTab('links'));
	$('search-input').addEventListener('input', () => {
		clearTimeout(searchTimer);
		searchTimer = setTimeout(runSearch, 80);
	});
	for (const id of ['filter-sender', 'filter-links', 'filter-from', 'filter-to']) {
		$(id).addEventListener('change', runSearch);
	}
	document.addEventListener('keydown', onGlobalKey);

	// reply, notifications, export
	$('reply-cancel').addEventListener('click', () => {
		cancelReply();
		input.focus();
	});
	$('notify-btn').addEventListener('click', toggleNotify);
	$('export-txt').addEventListener('click', () => exportHistory('txt'));
	$('export-json').addEventListener('click', () => exportHistory('json'));
	document.addEventListener('visibilitychange', () => {
		if (!document.hidden) resetTitle();
	});

	if (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) {
		const kbd = document.querySelector('.kbd');
		if (kbd) kbd.textContent = '⌘K';
	}

	show('login');
	applyPanels();
	renderNotifyBtn();
	updateSendState();

	// Ask the Worker whether config is complete so setup problems are obvious.
	api('/api/health').then(({ body }) => {
		if (body && body.ok === false) {
			setLoginStatus(`Server needs setup — missing: ${(body.missing || []).join(', ')}`, 'error');
		}
	}).catch(() => {});
}

if (document.readyState === 'loading') {
	document.addEventListener('DOMContentLoaded', boot);
} else {
	boot();
}
