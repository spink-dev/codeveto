/**
 * The hero terminal's output lines, and their one-time playback.
 *
 * The server render is the final state: every line and the static veto mark are visible.
 * With script and without reduced motion, the terminal plays once when it is in view:
 * the command types (TextType), the output lines appear 70 ms apart, and on a blocking
 * verdict the veto mark is stamped by a small Lottie animation. lottie-web (light build)
 * and the animation JSON load only when the terminal enters the viewport.
 *
 * If the terminal is already on screen when this hydrates and was not hidden before
 * first paint (see the inline script in Hero.astro), it is left as rendered rather than
 * being blanked in front of the reader.
 */
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { gsap } from 'gsap';
import TextType, { type TextTypePhase } from '../motion/TextType';
import type { TermLine } from '../../data/home';

interface Props {
  lines: TermLine[];
  /** The CLI's exit code; 1 (vetoed) shows the veto mark on the verdict line. */
  exitCode: number;
  /** Class on <html> that hides the output before first paint while this component loads. */
  pendingClass?: string;
}

/** Seconds between output lines (SPEC 12). */
const STAGGER = 0.07;
/** Seconds each line takes to appear. */
const LINE_IN = 0.32;
/** Seconds after the verdict line starts before the stamp plays. */
const STAMP_AFTER = 0.12;
/** Fraction of the terminal that must be visible to start. */
const IN_VIEW = 0.3;
/** Milliseconds to wait for the stamp player before showing the static mark instead. */
const STAMP_TIMEOUT = 1500;
/** The CLI's finding symbols (SPEC 8); only blocking (error) findings take the veto colour. */
const SYMBOLS = { error: '✕', warning: '▲', note: '·' } as const;

type StampPlayer = {
  lottie: typeof import('lottie-web/build/player/lottie_light').default;
  data: object;
};

const loadStamp = (): Promise<StampPlayer> =>
  Promise.all([import('lottie-web/build/player/lottie_light'), import('../../assets/lottie/veto-stamp.json')]).then(
    ([player, json]) => ({ lottie: player.default, data: json.default }),
  );

const within = <T,>(promise: Promise<T>, ms: number): Promise<T> =>
  Promise.race([promise, new Promise<T>((_, reject) => window.setTimeout(() => reject(new Error('timeout')), ms))]);

function VetoMark({ markRef }: { markRef: React.Ref<SVGSVGElement> }) {
  return (
    <svg ref={markRef} className="stamp-mark" width="22" height="22" viewBox="0 0 22 22" focusable="false">
      <rect width="22" height="22" rx="6" fill="var(--veto)"></rect>
      <rect x="5" y="9.5" width="12" height="3" rx="1.5" fill="#fff"></rect>
    </svg>
  );
}

export default function TerminalPlayback({ lines, exitCode, pendingClass = 'cv-intro-term' }: Props) {
  const codeRef = useRef<HTMLElement>(null);
  const markRef = useRef<SVGSVGElement>(null);
  const playerRef = useRef<HTMLSpanElement>(null);
  const stampRef = useRef<Promise<StampPlayer> | null>(null);
  const timelineRef = useRef<gsap.core.Timeline | null>(null);
  const liveRef = useRef(true);
  const [phase, setPhase] = useState<TextTypePhase>('static');

  // Align the message column across all findings, as the CLI does per file.
  const ruleWidth = Math.max(0, ...lines.map((l) => (l.kind === 'finding' ? l.rule.length : 0))) + 2;
  const stamped = exitCode === 1;

  // Decide before first paint after hydration: play later, or stay as rendered.
  useLayoutEffect(() => {
    const code = codeRef.current;
    const root = document.documentElement;
    if (!code) return;
    const pending = root.classList.contains(pendingClass);
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const box = (code.closest('figure') ?? code).getBoundingClientRect();
    const onScreen = box.top < window.innerHeight && box.bottom > 0;
    if (reduce || (onScreen && !pending)) {
      root.classList.remove(pendingClass);
      return;
    }
    gsap.set(code.querySelectorAll('[data-out]'), { opacity: 0 });
    if (markRef.current) gsap.set(markRef.current, { opacity: 0 });
    setPhase('armed');
  }, [pendingClass]);

  // The command line is empty now, so the pre-paint hiding can go.
  useLayoutEffect(() => {
    if (phase === 'armed') document.documentElement.classList.remove(pendingClass);
  }, [phase, pendingClass]);

  // Start once enough of the terminal is visible.
  useEffect(() => {
    const figure = codeRef.current?.closest('figure');
    if (phase !== 'armed' || !figure) return;
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (!entry?.isIntersecting) return;
        observer.disconnect();
        if (stamped) stampRef.current = loadStamp();
        setPhase('typing');
      },
      { threshold: IN_VIEW },
    );
    observer.observe(figure);
    return () => observer.disconnect();
  }, [phase, stamped]);

  useEffect(() => {
    liveRef.current = true;
    return () => {
      liveRef.current = false;
      timelineRef.current?.kill();
    };
  }, []);

  const playStamp = useCallback(async () => {
    const mark = markRef.current;
    const host = playerRef.current;
    const pending = stampRef.current;
    if (!mark || !host || !pending) return;
    try {
      const { lottie, data } = await within(pending, STAMP_TIMEOUT);
      if (!liveRef.current) return;
      const anim = lottie.loadAnimation({ container: host, renderer: 'svg', loop: false, autoplay: true, animationData: data });
      anim.addEventListener('complete', () => {
        // Hand back to the static mark (identical final frame) and free the player.
        gsap.set(mark, { opacity: 1 });
        anim.destroy();
      });
    } catch {
      gsap.to(mark, { opacity: 1, duration: 0.2, ease: 'none' });
    }
  }, []);

  const onTyped = useCallback(() => {
    const code = codeRef.current;
    if (!code) return;
    setPhase('static');
    const output = Array.from(code.querySelectorAll<HTMLElement>('[data-out]'));
    const tl = gsap.timeline();
    tl.fromTo(
      output,
      { opacity: 0, y: 4 },
      { opacity: 1, y: 0, duration: LINE_IN, ease: 'power3.out', stagger: STAGGER, clearProps: 'opacity,transform' },
    );
    const verdictAt = output.findIndex((el) => el.dataset.out === 'verdict');
    if (stamped && verdictAt >= 0) tl.call(() => void playStamp(), [], verdictAt * STAGGER + STAMP_AFTER);
    timelineRef.current = tl;
  }, [playStamp, stamped]);

  return (
    <code ref={codeRef}>
      {lines.map((l, i) => {
        // Lines are static and never reorder, so the index is a stable key.
        const key = `${i}-${l.kind}`;
        switch (l.kind) {
          case 'command':
            return (
              <span className="l" key={key}>
                <span className="faint">$</span> <TextType text={l.text} phase={phase} initialDelay={260} onComplete={onTyped} />
              </span>
            );
          case 'meta':
            return (
              <span className="l dim" data-out="" key={key}>
                {l.text}
              </span>
            );
          case 'blank':
            return (
              <span className="l" data-out="" key={key}>
                {' '}
              </span>
            );
          case 'file':
            return (
              <span className="l file" data-out="" key={key}>
                {l.text}
              </span>
            );
          case 'context':
            return (
              <span className="l dim" data-out="" key={key}>
                <span className="ln">{l.ln}</span>
                {'  '}
                {l.text}
              </span>
            );
          case 'added':
            return (
              <span className="l add" data-out="" key={key}>
                <span className="ln">{l.ln}</span>
                <span className="code">+ {l.text}</span>
              </span>
            );
          case 'finding':
            return (
              <span className="l" data-out="" key={key}>
                <span className="ln"></span>
                {'    '}
                <span className={l.severity === 'error' ? 'x' : 'dim'}>{SYMBOLS[l.severity]}</span>{' '}
                <span className="rid">{l.rule.padEnd(ruleWidth)}</span>
                {l.message}
              </span>
            );
          case 'verdict':
            return (
              <span className="l" data-out="verdict" key={key}>
                {stamped ? (
                  <span className="stamp" aria-hidden="true">
                    <VetoMark markRef={markRef} />
                    <span ref={playerRef} className="stamp-player"></span>
                  </span>
                ) : null}
                <span className="verdict">{l.label}</span>
                {l.text}
              </span>
            );
        }
      })}
    </code>
  );
}
