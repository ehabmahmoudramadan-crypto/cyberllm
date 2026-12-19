import { useEffect, useRef, useState } from 'react';

/**
 * A number that counts to its value when it appears. Motion is skipped when
 * the reader asked for reduced motion; the final value is always the value.
 */
export function CountUp(props: { value: number; duration?: number; suffix?: string }) {
  const { value, duration = 620 } = props;
  const [shown, setShown] = useState(value);
  const from = useRef(0);

  useEffect(() => {
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (reduce) {
      setShown(value);
      return;
    }
    const start = performance.now();
    const begin = from.current;
    let raf = 0;
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - (1 - t) ** 3;
      setShown(Math.round(begin + (value - begin) * eased));
      if (t < 1) raf = requestAnimationFrame(step);
      else from.current = value;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value, duration]);

  return (
    <span className="countup">
      {shown}
      {props.suffix ?? ''}
    </span>
  );
}
