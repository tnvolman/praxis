/**
 * Cron expression parsing and next-fire computation.
 *
 * Five fields plus optional seconds: `[sec] min hour dom mon dow`.
 * Supports `*`, `a-b`, `a-b/n`, `*​/n`, lists, names (`mon`, `jan`), `@macros`,
 * and `L` for last-day-of-month.
 *
 * Computed by stepping real Date objects in the target timezone rather than by
 * arithmetic on epoch milliseconds. That matters: on a DST spring-forward,
 * 02:30 does not exist, and on a fall-back it happens twice. Epoch arithmetic
 * silently fires a daily 02:30 job at the wrong wall-clock time for half the
 * year, or twice in one night. Stepping wall-clock fields and letting the
 * runtime resolve the offset gives the behaviour a person expects: "every day at
 * 02:30 local" means 02:30 local.
 */

export class CronError extends Error {
  override readonly name = 'CronError';
}

interface FieldSpec {
  readonly min: number;
  readonly max: number;
  readonly names?: Readonly<Record<string, number>>;
}

const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
                 jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 } as const;
const DAYS = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 } as const;

const FIELDS: readonly FieldSpec[] = [
  { min: 0, max: 59 },                 // second
  { min: 0, max: 59 },                 // minute
  { min: 0, max: 23 },                 // hour
  { min: 1, max: 31 },                 // day of month
  { min: 1, max: 12, names: MONTHS },  // month
  // Range allows 7: Sunday is written as both 0 and 7 in the wild. Normalised
  // to 0 after parsing, so the rest of the engine only ever sees 0-6.
  { min: 0, max: 7, names: DAYS },     // day of week
];

const MACROS: Readonly<Record<string, string>> = {
  '@yearly': '0 0 0 1 1 *', '@annually': '0 0 0 1 1 *',
  '@monthly': '0 0 0 1 * *', '@weekly': '0 0 0 * * 0',
  '@daily': '0 0 0 * * *', '@midnight': '0 0 0 * * *',
  '@hourly': '0 0 * * * *', '@minutely': '0 * * * * *',
};

export interface CronSchedule {
  readonly expression: string;
  readonly timezone: string;
  readonly seconds: ReadonlySet<number>;
  readonly minutes: ReadonlySet<number>;
  readonly hours: ReadonlySet<number>;
  readonly daysOfMonth: ReadonlySet<number>;
  readonly months: ReadonlySet<number>;
  readonly daysOfWeek: ReadonlySet<number>;
  readonly lastDayOfMonth: boolean;
  /** Vixie-cron rule: when both dom and dow are restricted, either may match. */
  readonly domRestricted: boolean;
  readonly dowRestricted: boolean;
}

export function parseCron(expr: string, timezone = 'UTC'): CronSchedule {
  const raw = expr.trim().toLowerCase();
  const expanded = MACROS[raw] ?? raw;
  let parts = expanded.split(/\s+/);

  if (parts.length === 5) parts = ['0', ...parts];   // classic 5-field
  if (parts.length !== 6) {
    throw new CronError(
      `cron '${expr}' has ${parts.length} fields; expected 5 (min hour dom mon dow) or 6 (with seconds)`);
  }

  let lastDayOfMonth = false;
  const domRaw = parts[3]!;
  if (domRaw === 'l' || domRaw.includes('l')) {
    lastDayOfMonth = true;
    parts[3] = domRaw === 'l' ? '*' : domRaw.replace(/l/g, '');
    if (parts[3] === '') parts[3] = '*';
  }

  const sets = parts.map((p, i) => parseField(p, FIELDS[i]!, expr));

  // Sunday is both 0 and 7 in common usage.
  const dow = sets[5]!;
  if (dow.has(7)) { dow.delete(7); dow.add(0); }

  validateTimezone(timezone, expr);

  return {
    expression: expr, timezone,
    seconds: sets[0]!, minutes: sets[1]!, hours: sets[2]!,
    daysOfMonth: sets[3]!, months: sets[4]!, daysOfWeek: dow,
    lastDayOfMonth,
    domRestricted: parts[3] !== '*' || lastDayOfMonth,
    dowRestricted: parts[5] !== '*',
  };
}

function parseField(field: string, spec: FieldSpec, expr: string): Set<number> {
  const out = new Set<number>();

  for (const part of field.split(',')) {
    if (part === '') throw new CronError(`cron '${expr}': empty list element`);

    const [rangePart, stepPart] = part.split('/');
    const step = stepPart === undefined ? 1 : Number(stepPart);
    if (!Number.isInteger(step) || step < 1) {
      throw new CronError(`cron '${expr}': bad step '${stepPart}'`);
    }

    let lo: number, hi: number;
    if (rangePart === '*' || rangePart === '?') {
      lo = spec.min; hi = spec.max;
    } else if (rangePart!.includes('-')) {
      const [a, b] = rangePart!.split('-');
      lo = resolve(a!, spec, expr); hi = resolve(b!, spec, expr);
    } else {
      lo = hi = resolve(rangePart!, spec, expr);
      if (stepPart !== undefined) hi = spec.max;  // `5/10` means 5,15,25,...
    }

    if (lo > hi) throw new CronError(`cron '${expr}': range ${lo}-${hi} is inverted`);
    if (lo < spec.min || hi > spec.max) {
      throw new CronError(`cron '${expr}': value out of range ${spec.min}-${spec.max}`);
    }
    for (let v = lo; v <= hi; v += step) out.add(v);
  }

  if (out.size === 0) throw new CronError(`cron '${expr}': field '${field}' matches nothing`);
  return out;
}

function resolve(token: string, spec: FieldSpec, expr: string): number {
  const named = spec.names?.[token];
  if (named !== undefined) return named;
  const n = Number(token);
  if (!Number.isInteger(n)) throw new CronError(`cron '${expr}': '${token}' is not a valid value`);
  return n;
}

function validateTimezone(tz: string, expr: string): void {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
  } catch {
    throw new CronError(`cron '${expr}': unknown timezone '${tz}'`);
  }
}

interface WallClock {
  year: number; month: number; day: number;
  hour: number; minute: number; second: number; dow: number;
}

/** Decompose an instant into wall-clock fields in a specific timezone. */
export function wallClockIn(tz: string, at: Date): WallClock {
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, hour12: false,
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', weekday: 'short',
  });
  const parts: Record<string, string> = {};
  for (const p of fmt.formatToParts(at)) parts[p.type] = p.value;

  const dowMap: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  return {
    year: Number(parts['year']),
    month: Number(parts['month']),
    day: Number(parts['day']),
    hour: Number(parts['hour']) % 24,
    minute: Number(parts['minute']),
    second: Number(parts['second']),
    dow: dowMap[parts['weekday'] ?? 'Sun'] ?? 0,
  };
}

function matches(s: CronSchedule, w: WallClock, daysInMonth: number): boolean {
  if (!s.seconds.has(w.second)) return false;
  if (!s.minutes.has(w.minute)) return false;
  if (!s.hours.has(w.hour)) return false;
  if (!s.months.has(w.month)) return false;

  if (s.lastDayOfMonth && w.day !== daysInMonth) return false;

  // Vixie semantics: if both day fields are restricted, EITHER matching is enough.
  const domOk = s.daysOfMonth.has(w.day);
  const dowOk = s.daysOfWeek.has(w.dow);
  if (s.domRestricted && s.dowRestricted) return domOk || dowOk;
  if (s.domRestricted) return domOk;
  if (s.dowRestricted) return dowOk;
  return true;
}

function daysInMonthOf(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

/**
 * Next fire time strictly after `after`.
 *
 * Steps second-by-second with coarse skips. Bounded by a horizon so an
 * unsatisfiable expression (`0 0 30 2 *` -- 30 February) returns null instead of
 * spinning forever.
 */
export function nextFire(s: CronSchedule, after: Date = new Date(), horizonDays = 366 * 5): Date | null {
  const limit = after.getTime() + horizonDays * 86_400_000;
  // Start on the next whole second.
  let t = Math.floor(after.getTime() / 1000) * 1000 + 1000;

  while (t <= limit) {
    const d = new Date(t);
    const w = wallClockIn(s.timezone, d);
    const dim = daysInMonthOf(w.year, w.month);

    if (matches(s, w, dim)) return d;

    // Coarse skipping: when a broad field cannot match, jump rather than
    // stepping a second at a time through a whole month.
    if (!s.months.has(w.month)) {
      t = Date.UTC(w.year, w.month, 1) - startOffset(s.timezone, w);
      continue;
    }
    const dayOk = (s.domRestricted && s.dowRestricted)
      ? (s.daysOfMonth.has(w.day) || s.daysOfWeek.has(w.dow))
      : s.domRestricted ? s.daysOfMonth.has(w.day)
      : s.dowRestricted ? s.daysOfWeek.has(w.dow) : true;
    if (!dayOk || (s.lastDayOfMonth && w.day !== dim)) {
      t += (24 - w.hour) * 3600_000 - w.minute * 60_000 - w.second * 1000;
      continue;
    }
    if (!s.hours.has(w.hour)) {
      t += 3600_000 - w.minute * 60_000 - w.second * 1000;
      continue;
    }
    if (!s.minutes.has(w.minute)) {
      t += 60_000 - w.second * 1000;
      continue;
    }
    t += 1000;
  }
  return null;
}

function startOffset(tz: string, w: WallClock): number {
  // Approximate the zone offset so a month-skip lands near the right instant;
  // the main loop corrects any drift.
  const asUtc = Date.UTC(w.year, w.month - 1, w.day, w.hour, w.minute, w.second);
  const probe = new Date(asUtc);
  const back = wallClockIn(tz, probe);
  const backUtc = Date.UTC(back.year, back.month - 1, back.day, back.hour, back.minute, back.second);
  return backUtc - asUtc;
}

/** Every fire time in a window. Used to compute missed runs after downtime. */
export function firesBetween(s: CronSchedule, from: Date, to: Date, cap = 1000): Date[] {
  const out: Date[] = [];
  let cursor = from;
  while (out.length < cap) {
    const n = nextFire(s, cursor);
    if (!n || n > to) break;
    out.push(n);
    cursor = n;
  }
  return out;
}

export function describeCron(s: CronSchedule): string {
  const f = (set: ReadonlySet<number>, max: number) =>
    set.size === max ? '*' : [...set].sort((a, b) => a - b).join(',');
  return `${f(s.seconds, 60)} ${f(s.minutes, 60)} ${f(s.hours, 24)} ` +
         `${s.lastDayOfMonth ? 'L' : f(s.daysOfMonth, 31)} ${f(s.months, 12)} ${f(s.daysOfWeek, 7)}` +
         ` (${s.timezone})`;
}
