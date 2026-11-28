/**
 * Copy button for a full SHA-256 value, matching CodeBlock's copy button: icon
 * cross-fades copy -> check, a visually hidden role=status announces the result, and
 * when the clipboard is unavailable the value is selected for manual copying.
 */
import { useEffect, useRef, useState } from 'react';

const RESET_MS = 2000;

function selectText(el: Element) {
  const selection = window.getSelection();
  if (!selection) return;
  const range = document.createRange();
  range.selectNodeContents(el);
  selection.removeAllRanges();
  selection.addRange(range);
}

type Props = {
  value: string;
  /** Element whose text is selected when copying fails. */
  targetId: string;
  label: string;
};

export default function CopyDigest({ value, targetId, label }: Props) {
  const [copied, setCopied] = useState(false);
  const [status, setStatus] = useState('');
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function copy() {
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch {
      ok = false;
    }
    window.clearTimeout(timer.current);
    if (ok) {
      setCopied(true);
      setStatus('Copied');
    } else {
      const target = document.getElementById(targetId);
      if (target) selectText(target);
      setStatus('Checksum selected, press Ctrl+C or Command+C to copy');
    }
    timer.current = window.setTimeout(() => {
      setCopied(false);
      setStatus('');
    }, RESET_MS);
  }

  return (
    <>
      <button type="button" className="rel-copy" aria-label={label} data-copied={copied ? '' : undefined} onClick={copy}>
        <svg
          className="rel-icon rel-icon-copy"
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <rect x="9" y="9" width="12" height="12" rx="2" />
          <path d="M5 15V5a2 2 0 0 1 2-2h10" />
        </svg>
        <svg
          className="rel-icon rel-icon-check"
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M5 12.5l4.5 4.5L19 7.5" />
        </svg>
      </button>
      <span className="vh" role="status">
        {status}
      </span>
    </>
  );
}
