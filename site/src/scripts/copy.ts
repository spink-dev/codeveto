/**
 * Copy buttons for [data-copy-block] elements (install commands and docs code blocks).
 * A block holds [data-copy-text], [data-copy-button] and a role=status [data-copy-status].
 * Copy uses navigator.clipboard; when that is unavailable or refused, the text is selected
 * so the user can copy it by hand, and the status says so ([data-copy-selected] on the
 * block overrides that message). One delegated listener serves every block on the page.
 */
const RESET_MS = 2000;
const SELECTED = 'Command selected, press Ctrl+C or Command+C to copy';
const timers = new WeakMap<HTMLElement, number>();

function selectText(el: Element) {
  const selection = window.getSelection();
  if (!selection) return;
  const range = document.createRange();
  range.selectNodeContents(el);
  selection.removeAllRanges();
  selection.addRange(range);
}

async function copy(block: HTMLElement) {
  const textEl = block.querySelector('[data-copy-text]');
  const button = block.querySelector<HTMLButtonElement>('[data-copy-button]');
  const status = block.querySelector<HTMLElement>('[data-copy-status]');
  if (!textEl || !button || !status) return;
  const text = textEl.textContent ?? '';

  let copied = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      copied = true;
    }
  } catch {
    copied = false;
  }

  window.clearTimeout(timers.get(block));
  if (copied) {
    button.dataset.copied = '';
    status.textContent = 'Copied';
  } else {
    selectText(textEl);
    status.textContent = block.dataset.copySelected || SELECTED;
  }
  timers.set(
    block,
    window.setTimeout(() => {
      delete button.dataset.copied;
      status.textContent = '';
    }, RESET_MS),
  );
}

document.addEventListener('click', (event) => {
  const button = (event.target as Element).closest('[data-copy-button]');
  const block = button?.closest<HTMLElement>('[data-copy-block]');
  if (block) void copy(block);
});
