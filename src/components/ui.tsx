import type { ReactNode } from 'react';
import { CountUp } from './CountUp';

export function Panel(props: {
  title: string;
  hint?: ReactNode;
  right?: ReactNode;
  children: ReactNode;
  tight?: boolean;
  id?: string;
}) {
  return (
    <section className="panel" id={props.id}>
      <header>
        <h2>{props.title}</h2>
        {props.hint ? <span className="hint">{props.hint}</span> : null}
        {props.right ? <span className="right">{props.right}</span> : null}
      </header>
      <div className={props.tight ? 'body tight' : 'body'}>{props.children}</div>
    </section>
  );
}

export function Stat(props: { label: string; value: ReactNode; unit?: string; foot?: ReactNode }) {
  return (
    <div className="stat">
      <div className="label">{props.label}</div>
      <div className="bignum">
        {typeof props.value === 'number' ? <CountUp value={props.value} /> : props.value}
        {props.unit ? <span className="unit">{props.unit}</span> : null}
      </div>
      {props.foot ? <div className="small muted" style={{ marginTop: 6 }}>{props.foot}</div> : null}
    </div>
  );
}

export function Empty(props: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <strong>{props.title}</strong>
      {props.children}
    </div>
  );
}

export function Loading(props: { what: string }) {
  return (
    <div className="loading" role="status" aria-live="polite">
      <span className="bar" aria-hidden="true" />
      Loading {props.what}
    </div>
  );
}

export function ErrorBox(props: { children: ReactNode }) {
  return (
    <div className="error" role="alert">
      {props.children}
    </div>
  );
}

export function Severity(props: { value: string | null; score: number | null }) {
  const sev = (props.value ?? 'UNSCORED').toLowerCase();
  const cls = sev === 'critical' ? 'chip signal' : 'chip';
  return (
    <span className={cls} title={`CVSS ${props.score ?? 'not scored'}`}>
      {sev}
      {props.score != null ? ` · ${props.score.toFixed(1)}` : ''}
    </span>
  );
}

export function Meter(props: { value: number; tone?: 'signal' | 'sim' | 'evidence'; label?: string }) {
  const pct = Math.max(0, Math.min(1, props.value)) * 100;
  return (
    <div>
      <div className={`meter ${props.tone ?? ''}`} role="img" aria-label={`${Math.round(pct)} percent`}>
        <i style={{ width: `${pct}%` }} />
      </div>
      {props.label ? <div className="small muted" style={{ marginTop: 3 }}>{props.label}</div> : null}
    </div>
  );
}
