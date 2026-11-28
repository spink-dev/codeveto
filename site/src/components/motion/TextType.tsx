/*
 * TextType, adapted from React Bits (https://reactbits.dev/text-animations/text-type).
 * Copyright (c) 2026 David Haz. MIT + Commons Clause License Condition v1.0:
 * used here as part of this website; the component may not be sold, sublicensed or
 * redistributed on its own.
 *
 * Changes for CodeVeto:
 * - Types one string once; no deleting, looping, typos, colours or per-character effects.
 * - The parent drives it through `phase`, and `static` (the server render) is the full,
 *   final text with no cursor, so the page reads the same without script or motion.
 * - A solid block cursor while typing, as a terminal shows it; no blink loop and no GSAP.
 *   It is positioned with a transform in `ch` units, so it suits monospace text only.
 * - The full text stays available to assistive technology while the visible copy types.
 */
import { useEffect, useRef, useState } from 'react';

export type TextTypePhase = 'static' | 'armed' | 'typing';

export interface TextTypeProps {
  text: string;
  /** static: the full text. armed: empty, cursor shown. typing: types, then calls onComplete. */
  phase: TextTypePhase;
  /** Milliseconds per character, picked between min and max for a human cadence. */
  speed?: { min: number; max: number };
  /** Milliseconds before the first character. */
  initialDelay?: number;
  onComplete?: () => void;
  className?: string;
}

const graphemes = (value: string): string[] => {
  if (typeof Intl !== 'undefined' && Intl.Segmenter) {
    return Array.from(new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(value), (part) => part.segment);
  }
  return Array.from(value);
};

const TextType = ({
  text,
  phase,
  speed = { min: 22, max: 42 },
  initialDelay = 0,
  onComplete,
  className = '',
}: TextTypeProps) => {
  const [count, setCount] = useState(0);
  const onCompleteRef = useRef(onComplete);
  const chars = graphemes(text);
  const total = chars.length;

  useEffect(() => {
    onCompleteRef.current = onComplete;
  }, [onComplete]);

  useEffect(() => {
    if (phase !== 'typing') {
      setCount(0);
      return;
    }
    if (count >= total) {
      onCompleteRef.current?.();
      return;
    }
    const delay = (count === 0 ? initialDelay : 0) + speed.min + Math.random() * (speed.max - speed.min);
    const timer = window.setTimeout(() => setCount((c) => c + 1), delay);
    return () => window.clearTimeout(timer);
  }, [phase, count, total, initialDelay, speed.min, speed.max]);

  if (phase === 'static') return <span className={`text-type ${className}`}>{text}</span>;

  return (
    <span className={`text-type ${className}`}>
      <span className="vh">{text}</span>
      <span aria-hidden="true">{chars.slice(0, count).join('')}</span>
      {/* Moved by transform, never by layout, so typing causes no layout shift (monospace: 1 char = 1ch). */}
      <span className="text-type__cursor" aria-hidden="true" style={{ transform: `translateX(${count}ch)` }} />
    </span>
  );
};

export default TextType;
