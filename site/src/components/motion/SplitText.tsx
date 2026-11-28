/*
 * SplitText, adapted from React Bits (https://reactbits.dev/text-animations/split-text).
 * Copyright (c) 2026 David Haz. MIT + Commons Clause License Condition v1.0:
 * used here as part of this website; the component may not be sold, sublicensed or
 * redistributed on its own.
 *
 * Changes for CodeVeto:
 * - Renders server-side text in explicit rows, so the static HTML is the final state.
 * - One effect only: lines rise once inside a mask (GSAP SplitText, `mask: 'lines'`).
 *   No ScrollTrigger, hover, loop, colour or spring variants.
 * - Plays only while a pre-paint class (set by an inline script on the page) still hides
 *   the text, so there is never a flash of visible text that then disappears. If that
 *   class is gone (reduced motion, or the page's timeout already showed the text), the
 *   component does nothing.
 * - Reverts the split when the animation ends, so the DOM is the server-rendered text again.
 */
import { useRef } from 'react';
import { gsap } from 'gsap';
import { SplitText as GSAPSplitText } from 'gsap/SplitText';
import { useGSAP } from '@gsap/react';

gsap.registerPlugin(GSAPSplitText, useGSAP);

export interface SplitTextProps {
  /** Text rows; each renders as its own block so line breaks match the design without script. */
  rows: string[];
  tag?: 'h1' | 'h2';
  className?: string;
  /** Class of each row element. */
  rowClassName?: string;
  /** Seconds each line takes to rise. */
  duration?: number;
  /** Seconds between lines. */
  stagger?: number;
  ease?: string;
  /** Class on <html> that hides the text until this component has set the start state. */
  pendingClass?: string;
}

const SplitText = ({
  rows,
  tag: Tag = 'h1',
  className,
  rowClassName = 'row',
  duration = 0.6,
  stagger = 0.06,
  ease = 'expo.out',
  pendingClass = 'cv-intro',
}: SplitTextProps) => {
  const ref = useRef<HTMLHeadingElement>(null);

  useGSAP(
    () => {
      const el = ref.current;
      const root = document.documentElement;
      if (!el || !root.classList.contains(pendingClass)) return;

      const show = () => root.classList.remove(pendingClass);
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        show();
        return;
      }

      let live = true;
      let split: GSAPSplitText | undefined;
      let tween: gsap.core.Tween | undefined;

      const play = () => {
        // Unmounted, or the page's timeout already showed the final text: leave it as is.
        if (!live || !root.classList.contains(pendingClass)) return;
        split = GSAPSplitText.create(el.querySelectorAll(`.${rowClassName}`), {
          type: 'lines',
          mask: 'lines',
          linesClass: 'split-line',
          aria: 'none',
        });
        // Room for descenders inside each mask; the negative margin keeps the layout unchanged.
        gsap.set(split.masks, { paddingBottom: '0.12em', marginBottom: '-0.12em' });
        tween = gsap.from(split.lines, {
          yPercent: 120,
          duration,
          ease,
          stagger,
          onComplete: () => {
            split?.revert();
            split = undefined;
          },
        });
        // The start state is set (immediateRender), so the text can be shown in this same frame.
        show();
      };

      if (!document.fonts || document.fonts.status === 'loaded') play();
      else void document.fonts.ready.then(play);

      return () => {
        live = false;
        tween?.kill();
        split?.revert();
        show();
      };
    },
    { scope: ref },
  );

  return (
    <Tag ref={ref} className={className}>
      {rows.map((row) => (
        <span className={rowClassName} key={row}>
          {row}{' '}
        </span>
      ))}
    </Tag>
  );
};

export default SplitText;
