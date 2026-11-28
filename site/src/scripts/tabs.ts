/**
 * Accessible tabs with roving focus (WAI-ARIA tabs pattern, automatic activation).
 *
 * Markup contract:
 *   <div data-tabs [data-storage-key="..."]>
 *     <div role="tablist" [aria-orientation="vertical"]>
 *       <button role="tab" data-value="x" aria-controls="panel-x" aria-selected tabindex>...</button>
 *     </div>
 *     <div role="tabpanel" id="panel-x" [hidden]>...</div>
 *   </div>
 *
 * The server-rendered state is complete on its own; this script only adds interaction
 * and, when a storage key is given, restores the last choice. Panels switch instantly.
 */

function readStored(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage blocked: the choice still applies for this page view */
  }
}

function initTabs(root: HTMLElement) {
  const list = root.querySelector<HTMLElement>('[role="tablist"]');
  if (!list) return;
  const tabs = Array.from(list.querySelectorAll<HTMLElement>('[role="tab"]'));
  if (tabs.length === 0) return;
  const storageKey = root.dataset.storageKey;

  function select(tab: HTMLElement, { focus = false, store = false } = {}) {
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
      const panelId = t.getAttribute('aria-controls');
      const panel = panelId ? document.getElementById(panelId) : null;
      if (panel) panel.hidden = !selected;
    }
    if (focus) tab.focus();
    if (store && storageKey && tab.dataset.value) writeStored(storageKey, tab.dataset.value);
  }

  if (storageKey) {
    const stored = readStored(storageKey);
    const match = tabs.find((t) => t.dataset.value === stored);
    if (match) select(match);
  }

  list.addEventListener('click', (event) => {
    const tab = (event.target as Element).closest<HTMLElement>('[role="tab"]');
    if (tab && tabs.includes(tab)) select(tab, { store: true });
  });

  list.addEventListener('keydown', (event) => {
    const current = tabs.indexOf(document.activeElement as HTMLElement);
    if (current === -1) return;
    let next: number | null = null;
    switch (event.key) {
      case 'ArrowRight':
      case 'ArrowDown':
        next = (current + 1) % tabs.length;
        break;
      case 'ArrowLeft':
      case 'ArrowUp':
        next = (current - 1 + tabs.length) % tabs.length;
        break;
      case 'Home':
        next = 0;
        break;
      case 'End':
        next = tabs.length - 1;
        break;
    }
    if (next === null) return;
    event.preventDefault();
    const target = tabs[next];
    if (target) select(target, { focus: true, store: true });
  });
}

document.querySelectorAll<HTMLElement>('[data-tabs]').forEach(initTabs);
