/**
 * Site search (src/components/Search.astro): opens the dialog from the nav triggers
 * ([data-search-trigger], plain links to /docs/ without script), Ctrl+K / Cmd+K (toggle, from
 * anywhere) and `/` (outside text fields), loads /search.json on first open (prefetched when a
 * trigger is hovered or focused) and ranks with search-core.mjs.
 *
 * The input is an ARIA combobox: focus stays in it, ArrowUp/ArrowDown move the active option
 * (wrapping), Enter opens it, Esc closes the dialog (native cancel; in the input, handled here
 * because a search field would spend Esc on clearing its text). Opening a result on the
 * current page closes the dialog first, so the anchor can scroll. Opening and closing dispatch
 * `codeveto:search-open` and `codeveto:search-close` on document (smooth-scroll.ts stops Lenis).
 * Results are built with DOM nodes and textContent only.
 */
import { pages, prepare, search } from '../lib/search-core.mjs';
import type { PreparedEntry, Range, SearchEntry, SearchGroup, SearchIndex, SearchResult } from '../lib/search-core.mjs';

const INDEX_URL = '/search.json';
/** Average glyph width of the 0.8125rem excerpt line, in px. */
const EXCERPT_CHAR_PX = 6.5;

function isEditable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || target.matches('input, textarea, select');
}

function isApple(): boolean {
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } };
  return /mac|iphone|ipad|ipod/i.test(nav.userAgentData?.platform || nav.platform || '');
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** `text` as a span with the given ranges wrapped in <mark>. */
function marked(text: string, ranges: Range[], className: string): HTMLSpanElement {
  const span = el('span', className);
  let last = 0;
  for (const [start, end] of ranges) {
    if (start > last) span.append(text.slice(last, start));
    span.append(el('mark', undefined, text.slice(start, end)));
    last = end;
  }
  if (last < text.length) span.append(text.slice(last));
  return span;
}

function init(dialog: HTMLDialogElement) {
  const input = dialog.querySelector<HTMLInputElement>('[data-search-input]');
  const list = dialog.querySelector<HTMLElement>('[data-search-results]');
  const message = dialog.querySelector<HTMLElement>('[data-search-message]');
  const status = dialog.querySelector<HTMLElement>('[data-search-status]');
  const closeButton = dialog.querySelector<HTMLButtonElement>('[data-search-close]');
  if (!input || !list || !message || !status || !closeButton) return;
  const triggers = Array.from(document.querySelectorAll<HTMLAnchorElement>('[data-search-trigger]'));

  if (isApple()) {
    document.querySelectorAll('[data-search-key]').forEach((key) => (key.textContent = '⌘K'));
  }

  let entries: SearchEntry[] | null = null;
  let prepared: PreparedEntry[] = [];
  let loading: Promise<void> | null = null;
  let failed = false;

  function load(): Promise<void> {
    if (entries) return Promise.resolve();
    loading ??= fetch(INDEX_URL, { credentials: 'same-origin' })
      .then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json() as Promise<SearchIndex>;
      })
      .then((data) => {
        if (!data || !Array.isArray(data.e)) throw new Error('malformed search index');
        entries = data.e;
        prepared = prepare(entries);
        failed = false;
      })
      .catch(() => {
        failed = true;
        loading = null; // the next open tries again
      });
    return loading;
  }

  let options: HTMLAnchorElement[] = [];
  let active = -1;
  let opener: HTMLElement | null = null;
  let pending: URL | null = null;

  function announce(text: string) {
    if (status && status.textContent !== text) status.textContent = text;
  }

  function setExpanded(expanded: boolean) {
    input!.setAttribute('aria-expanded', String(expanded));
    if (!expanded) input!.removeAttribute('aria-activedescendant');
  }

  function showMessage(...lines: (string | Node)[][]) {
    message!.replaceChildren(
      ...lines.map((parts) => {
        const p = el('p');
        p.append(...parts);
        return p;
      }),
    );
    message!.hidden = false;
  }

  function setActive(index: number, scroll: boolean) {
    if (!options.length) return;
    const next = ((index % options.length) + options.length) % options.length;
    options[active]?.setAttribute('aria-selected', 'false');
    active = next;
    const option = options[active]!;
    option.setAttribute('aria-selected', 'true');
    input!.setAttribute('aria-activedescendant', option.id);
    if (!scroll) return;
    if (active === 0) list!.parentElement?.scrollTo({ top: 0 });
    else option.scrollIntoView({ block: 'nearest' });
  }

  function option(result: SearchResult, n: number): HTMLAnchorElement {
    const { entry } = result;
    const a = el('a', 'search-option');
    a.href = entry.u;
    a.id = `search-option-${n}`;
    a.tabIndex = -1;
    a.setAttribute('role', 'option');
    a.setAttribute('aria-selected', 'false');

    const line = el('span', 'search-line');
    if (entry.k === 'r') {
      line.append(
        marked(entry.i ?? '', result.id, 'search-id'),
        ' ',
        el('span', `search-sev-${entry.s ?? 'note'}`, entry.s ?? 'note'),
        ' ',
        marked(entry.t, result.title, 'search-dim'),
      );
    } else {
      if (entry.k === 'd' && entry.p) {
        const sep = el('span', 'search-dim', '›');
        sep.setAttribute('aria-hidden', 'true');
        line.append(marked(entry.p, result.parent, 'search-dim'), ' ', sep, ' ');
      }
      line.append(marked(entry.t, result.title, 'search-title'));
    }
    a.append(line);

    if (entry.k === 'e' && entry.i) a.append(marked(entry.i, result.id, 'search-excerpt search-id'));
    else if (result.excerpt.text) a.append(marked(result.excerpt.text, result.excerpt.ranges, 'search-excerpt'));
    return a;
  }

  /**
   * About 110 characters, fewer when the excerpt line shows fewer (phones), so that the
   * centred match stays inside the visible part of the one-line excerpt.
   */
  function excerptLength(): number {
    const width = list!.clientWidth - 24; // option padding
    const visible = Math.floor(width / EXCERPT_CHAR_PX);
    return width > 0 ? Math.max(40, Math.min(110, Math.floor(visible * 1.6))) : 110;
  }

  function render() {
    list!.replaceChildren();
    options = [];
    active = -1;

    if (!entries) {
      setExpanded(false);
      if (failed) {
        const link = el('a', undefined, 'Browse the docs');
        link.href = '/docs/';
        showMessage(['Search is unavailable right now.'], [link]);
        announce('Search is unavailable right now.');
      } else {
        showMessage(['Loading…']);
        announce('');
      }
      return;
    }

    const query = input!.value;
    const empty = !query.trim();
    const groups: SearchGroup[] = empty
      ? [
          {
            kind: 'p',
            label: 'Go to',
            results: pages(entries).map((entry) => ({
              entry,
              score: 0,
              title: [],
              id: [],
              parent: [],
              excerpt: { text: '', ranges: [] },
            })),
          },
        ]
      : search(prepared, query, { excerptLength: excerptLength() });

    if (!groups.length || !groups.some((g) => g.results.length)) {
      setExpanded(false);
      showMessage([`No results for “${query.trim()}”.`], ['Try a rule ID such as secrets/private-key or a flag such as --anchor.']);
      announce(`No results for “${query.trim()}”.`);
      return;
    }

    message!.hidden = true;
    message!.replaceChildren();
    let n = 0;
    groups.forEach((g, gi) => {
      const group = el('div', 'search-group');
      group.setAttribute('role', 'group');
      const label = el('div', 'search-group-label', g.label);
      label.id = `search-group-${gi}`;
      group.setAttribute('aria-labelledby', label.id);
      group.append(label);
      for (const result of g.results) {
        const node = option(result, n++);
        options.push(node);
        group.append(node);
      }
      list!.append(group);
    });
    setExpanded(true);
    setActive(0, false);
    list!.parentElement?.scrollTo({ top: 0 });
    announce(empty ? `${n} pages` : `${n} ${n === 1 ? 'result' : 'results'}`);
  }

  function visibleTrigger(): HTMLElement | null {
    return triggers.find((t) => t.getClientRects().length > 0) ?? null;
  }

  function open(from?: HTMLElement) {
    if (dialog.open) return;
    const focused = document.activeElement;
    opener = from ?? (focused instanceof HTMLElement && focused !== document.body ? focused : visibleTrigger());
    dialog.showModal();
    document.dispatchEvent(new CustomEvent('codeveto:search-open'));
    input!.focus();
    input!.select();
    render();
    if (!entries) {
      void load().then(() => {
        if (dialog.open) render();
      });
    }
  }

  function close() {
    if (dialog.open) dialog.close();
  }

  /** Close the dialog, then follow the link (see the close handler). */
  function go(link: HTMLAnchorElement) {
    pending = new URL(link.href, location.href);
    close();
  }

  dialog.addEventListener('close', () => {
    document.dispatchEvent(new CustomEvent('codeveto:search-close'));
    const url = pending;
    pending = null;
    if (!url) {
      opener?.focus({ preventScroll: true });
      return;
    }
    const samePage = url.origin === location.origin && url.pathname === location.pathname && url.search === location.search;
    if (!samePage) {
      location.assign(url.href);
    } else if (url.hash && url.hash === location.hash) {
      // Same anchor as now: assigning the hash again would not scroll.
      document.getElementById(decodeURIComponent(url.hash.slice(1)))?.scrollIntoView();
    } else if (url.hash) {
      location.hash = url.hash;
    } else {
      opener?.focus({ preventScroll: true });
    }
  });

  input.addEventListener('input', render);

  input.addEventListener('keydown', (event) => {
    if (event.isComposing) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      setActive(active + (event.key === 'ArrowDown' ? 1 : -1), true);
    } else if (event.key === 'Escape') {
      // In a non-empty search field, Chrome and Safari spend Esc on clearing the text and the
      // dialog stays open; Esc should always close.
      event.preventDefault();
      close();
    } else if (event.key === 'Enter') {
      const current = options[active];
      if (current) {
        event.preventDefault();
        go(current);
      }
    }
  });

  list.addEventListener('mousemove', (event) => {
    const target = (event.target as Element).closest<HTMLAnchorElement>('[role="option"]');
    const index = target ? options.indexOf(target) : -1;
    if (index !== -1 && index !== active) setActive(index, false);
  });

  list.addEventListener('click', (event) => {
    const target = (event.target as Element).closest<HTMLAnchorElement>('[role="option"]');
    if (!target || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    go(target);
  });

  closeButton.addEventListener('click', close);

  // A click on the backdrop (outside the box) closes the dialog.
  dialog.addEventListener('click', (event) => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    const inside =
      event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
    if (!inside) close();
  });

  const prefetch = () => void load();
  for (const trigger of triggers) {
    trigger.setAttribute('role', 'button');
    trigger.setAttribute('aria-haspopup', 'dialog');
    trigger.addEventListener('click', (event) => {
      // Modified clicks keep the link's default (the docs, perhaps in a new tab).
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      open(trigger);
    });
    trigger.addEventListener('keydown', (event) => {
      if (event.key === ' ') {
        event.preventDefault();
        open(trigger);
      }
    });
    trigger.addEventListener('pointerenter', prefetch, { once: true });
    trigger.addEventListener('focus', prefetch, { once: true });
  }

  document.addEventListener('keydown', (event) => {
    if (event.isComposing) return;
    if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (dialog.open) close();
      else open();
      return;
    }
    // Shift is allowed: some keyboard layouts need it to type `/`.
    if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey && !dialog.open && !isEditable(event.target)) {
      event.preventDefault();
      open();
    }
  });
}

const dialog = document.querySelector<HTMLDialogElement>('dialog[data-search]');
if (dialog) init(dialog);
