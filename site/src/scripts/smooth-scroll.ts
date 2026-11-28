/**
 * Lenis smooth scroll for the home page only (SPEC 12), driven by the GSAP ticker.
 *
 * lerp 0.4 reads as native scroll with the edge taken off; anchors: true keeps in-page
 * links working (Lenis honours scroll-padding-top). The nested scrollers on this page (code
 * blocks, snippets, the terminal) only scroll sideways, so they carry
 * data-lenis-prevent-horizontal: sideways gestures stay native inside them, while vertical
 * scrolling over them still moves the page. A nested scroller that scrolls vertically would
 * take data-lenis-prevent instead. Under prefers-reduced-motion: reduce, Lenis is never
 * created and the page keeps native scroll; switching the preference at runtime destroys or
 * creates it.
 *
 * The site has no client-side routing or view transitions, so a normal navigation away
 * tears it down with the page.
 */
import Lenis from 'lenis';
import 'lenis/dist/lenis.css';
import { gsap } from 'gsap';

const mm = gsap.matchMedia();

mm.add('(prefers-reduced-motion: no-preference)', () => {
  const lenis = new Lenis({ lerp: 0.4, anchors: true, autoRaf: false });
  const tick = (time: number) => lenis.raf(time * 1000);
  gsap.ticker.add(tick);
  gsap.ticker.lagSmoothing(0);
  return () => {
    gsap.ticker.remove(tick);
    gsap.ticker.lagSmoothing(500, 33);
    lenis.destroy();
  };
});
