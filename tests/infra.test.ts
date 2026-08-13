/**
 * Infrastructure-layer security tests.
 *
 * The jail and SSRF suites are adversarial by design: each case is an escape
 * technique that works against a naive implementation.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, mkdirSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';

import { FsJail, JailEscape, ALWAYS_DENY } from '../packages/tools/src/fsjail.js';
import { classifyAddress, HttpProxy, SsrfBlocked, DEFAULT_HTTP_POLICY, httpEgressPurpose } from '../packages/tools/src/http.js';
import { parseCron, nextFire, firesBetween, CronError, wallClockIn } from '../packages/kernel/src/pulse/cron.js';
import { SessionManager, SessionError } from '../packages/kernel/src/session/session.js';
import { Outbox, OutboxFull, type Fragment } from '../packages/kernel/src/session/outbox.js';
import { Cortex } from '../packages/kernel/src/memory/cortex.js';
import { Warden } from '../packages/kernel/src/warden/warden.js';
import { PolicyEngine } from '../packages/kernel/src/warden/policy.js';
import { EgressFirewall, defaultSinks } from '../packages/kernel/src/firewall/egress.js';
import { readFileSync } from 'node:fs';

const POLICY = JSON.parse(readFileSync('policy/default.policy.json', 'utf8'));

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'praxis-infra-')); });
afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

// ===========================================================================
describe('filesystem jail', () => {
// ===========================================================================

  const makeJail = (roots: string[], extra: Partial<{ followSymlinks: boolean }> = {}) =>
    new FsJail({ roots, deny: [], maxFileBytes: 1024 * 1024,
                 followSymlinks: extra.followSymlinks ?? false });

  it('permits paths inside a root', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    writeFileSync(join(root, 'a.txt'), 'hi');

    const j = makeJail([root]);
    await expect(j.resolvePath(join(root, 'a.txt'), { mustExist: true })).resolves.toContain('a.txt');
  });

  it('blocks ../ traversal', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    writeFileSync(join(dir, 'secret.txt'), 'nope');

    const j = makeJail([root]);
    await expect(j.resolvePath(join(root, '..', 'secret.txt'), { mustExist: true }))
      .rejects.toThrow(JailEscape);
  });

  it('blocks escape via a symlink pointing outside the jail', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    writeFileSync(join(dir, 'outside.txt'), 'secret');
    symlinkSync(join(dir, 'outside.txt'), join(root, 'link.txt'));

    const j = makeJail([root], { followSymlinks: true });
    await expect(j.resolvePath(join(root, 'link.txt'), { mustExist: true }))
      .rejects.toThrow(JailEscape);
  });

  it('blocks escape via a symlinked PARENT DIRECTORY', async () => {
    // The subtle one: the named file is fine, but an ancestor is a symlink out.
    const root = join(dir, 'work');
    const outside = join(dir, 'elsewhere');
    mkdirSync(root, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(outside, 'loot.txt'), 'secret');
    symlinkSync(outside, join(root, 'subdir'));

    const j = makeJail([root], { followSymlinks: true });
    await expect(j.resolvePath(join(root, 'subdir', 'loot.txt'), { mustExist: true }))
      .rejects.toThrow(JailEscape);
  });

  it('refuses to follow a symlink at all when followSymlinks is off', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    writeFileSync(join(root, 'real.txt'), 'data');
    symlinkSync(join(root, 'real.txt'), join(root, 'alias.txt'));

    const j = makeJail([root], { followSymlinks: false });
    // Target is inside the jail, but the link itself is still refused.
    await expect(j.resolvePath(join(root, 'alias.txt'), { mustExist: true }))
      .rejects.toThrow(/symlink/);
  });

  it('denies always-deny paths even when they are inside a granted root', async () => {
    const root = join(dir, 'home');
    mkdirSync(join(root, '.ssh'), { recursive: true });
    writeFileSync(join(root, '.ssh', 'id_rsa'), 'KEY');

    const j = makeJail([root]);
    await expect(j.resolvePath(join(root, '.ssh', 'id_rsa'), { mustExist: true }))
      .rejects.toThrow(/deny-list/);
  });

  it('denies a deny-listed path reached through a differently-named symlink', async () => {
    const root = join(dir, 'home');
    mkdirSync(join(root, '.ssh'), { recursive: true });
    writeFileSync(join(root, '.ssh', 'id_rsa'), 'KEY');
    symlinkSync(join(root, '.ssh'), join(root, 'innocent'));

    const j = makeJail([root], { followSymlinks: true });
    // Denial is decided on the RESOLVED path, not the requested name.
    await expect(j.resolvePath(join(root, 'innocent', 'id_rsa'), { mustExist: true }))
      .rejects.toThrow(/deny-list/);
  });

  it('rejects a NUL byte in the path', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    await expect(makeJail([root]).resolvePath(`${root}/a\0.txt`, { mustExist: false }))
      .rejects.toThrow(/NUL/);
  });

  it('grants nothing when no roots are configured', async () => {
    await expect(makeJail([]).resolvePath('/etc/passwd', { mustExist: true }))
      .rejects.toThrow(/no filesystem roots/);
  });

  it('allows a not-yet-existing file whose ancestors are inside the jail', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    const j = makeJail([root]);
    await expect(j.resolvePath(join(root, 'new', 'deep', 'f.txt'), { mustExist: false }))
      .resolves.toContain('f.txt');
  });

  it('blocks a not-yet-existing path whose ancestors escape the jail', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    const j = makeJail([root]);
    await expect(j.resolvePath(join(dir, 'elsewhere', 'new.txt'), { mustExist: false }))
      .rejects.toThrow(JailEscape);
  });

  it('O_NOFOLLOW blocks writing through a symlink swapped in after the check', async () => {
    const root = join(dir, 'work');
    mkdirSync(root, { recursive: true });
    writeFileSync(join(dir, 'target.txt'), 'original');

    const j = makeJail([root], { followSymlinks: true });
    const full = await j.resolvePath(join(root, 'inject.txt'), { mustExist: false });
    // Simulate the TOCTOU race: attacker plants the symlink post-validation.
    symlinkSync(join(dir, 'target.txt'), join(root, 'inject.txt'));

    await expect(j.openForWrite(full, false)).rejects.toThrow(/symlink|TOCTOU/);
    expect(readFileSync(join(dir, 'target.txt'), 'utf8')).toBe('original');
  });

  it('the always-deny list covers the agent\'s own state directory', () => {
    expect(ALWAYS_DENY).toContain('.praxis');
    expect(ALWAYS_DENY).toContain('.ssh');
    expect(ALWAYS_DENY).toContain('.aws');
  });
});

// ===========================================================================
describe('SSRF guard', () => {
// ===========================================================================

  it('blocks every private and special-use IPv4 range', () => {
    const blocked = ['127.0.0.1', '127.1.2.3', '10.0.0.1', '10.255.255.255',
                     '172.16.0.1', '172.31.255.254', '192.168.1.1',
                     '169.254.169.254', '100.64.0.1', '0.0.0.0',
                     '224.0.0.1', '240.0.0.1', '192.0.0.1', '198.18.0.1'];
    for (const ip of blocked) expect(classifyAddress(ip), ip).not.toBeNull();
  });

  it('specifically blocks the cloud metadata endpoint', () => {
    expect(classifyAddress('169.254.169.254')).toMatch(/metadata/i);
  });

  it('allows ordinary public addresses', () => {
    for (const ip of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']) {
      expect(classifyAddress(ip), ip).toBeNull();
    }
  });

  it('blocks IPv4-mapped IPv6 forms of loopback and metadata', () => {
    expect(classifyAddress('::ffff:127.0.0.1')).toMatch(/loopback/);
    expect(classifyAddress('::ffff:169.254.169.254')).toMatch(/metadata/i);
    expect(classifyAddress('::ffff:10.0.0.1')).toMatch(/RFC1918/);
    // Hex-form of 127.0.0.1
    expect(classifyAddress('::ffff:7f00:1')).toMatch(/loopback/);
  });

  it('blocks IPv6 loopback, ULA, link-local and multicast', () => {
    expect(classifyAddress('::1')).toMatch(/loopback/);
    expect(classifyAddress('fc00::1')).toMatch(/unique local/);
    expect(classifyAddress('fd12:3456::1')).toMatch(/unique local/);
    expect(classifyAddress('fe80::1')).toMatch(/link-local/);
    expect(classifyAddress('ff02::1')).toMatch(/multicast/);
  });

  it('blocks translation prefixes that reach private v4 space', () => {
    expect(classifyAddress('64:ff9b::1')).toMatch(/NAT64/);
    expect(classifyAddress('2002:7f00:1::1')).toMatch(/6to4/);
  });

  it('rejects non-https schemes and embedded credentials', async () => {
    const fw = new EgressFirewall(new Cortex(join(dir, 'a.db')).ledger);
    for (const s of defaultSinks()) fw.register(s);
    const proxy = new HttpProxy(fw, { ...DEFAULT_HTTP_POLICY, allowHosts: ['example.com'] });
    const base = { sessionId: 's', labels: (await import('../packages/kernel/src/labels.js'))
      .LabelSet.of(['public:web'], 'system') };

    await expect(proxy.fetch({ ...base, url: 'http://example.com/' })).rejects.toThrow(/https only/);
    await expect(proxy.fetch({ ...base, url: 'file:///etc/passwd' })).rejects.toThrow(SsrfBlocked);
    await expect(proxy.fetch({ ...base, url: 'https://user:pw@example.com/' }))
      .rejects.toThrow(/credentials embedded/);
  });

  it('refuses a host that is not on the allowlist', async () => {
    const fw = new EgressFirewall(new Cortex(join(dir, 'b.db')).ledger);
    for (const s of defaultSinks()) fw.register(s);
    const proxy = new HttpProxy(fw, { ...DEFAULT_HTTP_POLICY, allowHosts: ['example.com'] });
    const { LabelSet } = await import('../packages/kernel/src/labels.js');

    await expect(proxy.fetch({
      url: 'https://evil.example/', sessionId: 's', labels: LabelSet.of(['public:web'], 'system'),
    })).rejects.toThrow(/not in the session's allowlist/);
  });

  it('refuses a literal private IP even when allowlisted by name', async () => {
    const fw = new EgressFirewall(new Cortex(join(dir, 'c.db')).ledger);
    for (const s of defaultSinks()) fw.register(s);
    const proxy = new HttpProxy(fw, { ...DEFAULT_HTTP_POLICY, allowHosts: ['169.254.169.254'] });
    const { LabelSet } = await import('../packages/kernel/src/labels.js');

    await expect(proxy.fetch({
      url: 'https://169.254.169.254/latest/meta-data/',
      sessionId: 's', labels: LabelSet.of(['public:web'], 'system'),
    })).rejects.toThrow(/metadata/i);
  });

  it('refuses methods outside the allowed set', async () => {
    const fw = new EgressFirewall(new Cortex(join(dir, 'd.db')).ledger);
    for (const s of defaultSinks()) fw.register(s);
    const proxy = new HttpProxy(fw, { ...DEFAULT_HTTP_POLICY, allowHosts: ['example.com'] });
    const { LabelSet } = await import('../packages/kernel/src/labels.js');

    await expect(proxy.fetch({
      url: 'https://example.com/', method: 'DELETE',
      sessionId: 's', labels: LabelSet.of(['public:web'], 'system'),
    })).rejects.toThrow(/method DELETE/);
  });

  it('HTTP egress purpose redacts bot tokens in the path', () => {
    const token = '123456789:AAF-test-token-not-a-real-one_xxxxxxxxxxx';
    const purpose = httpEgressPurpose(
      'POST', new URL(`https://api.telegram.org/bot${token}/getMe`));
    expect(purpose).toBe('POST api.telegram.org/bot<redacted>/getMe');
    expect(purpose).not.toContain(token);
  });
});

// ===========================================================================
describe('cron', () => {
// ===========================================================================

  it('parses 5-field and 6-field forms', () => {
    expect(parseCron('*/15 * * * *').minutes.size).toBe(4);
    expect(parseCron('30 */15 * * * *').seconds.has(30)).toBe(true);
  });

  it('expands macros', () => {
    const daily = parseCron('@daily');
    expect([...daily.hours]).toEqual([0]);
    expect([...daily.minutes]).toEqual([0]);
  });

  it('accepts month and day names', () => {
    const s = parseCron('0 0 * jan-mar mon,fri');
    expect([...s.months].sort((a, b) => a - b)).toEqual([1, 2, 3]);
    expect([...s.daysOfWeek].sort((a, b) => a - b)).toEqual([1, 5]);
  });

  it('treats day 7 as Sunday', () => {
    expect([...parseCron('0 0 * * 7').daysOfWeek]).toEqual([0]);
  });

  it('rejects malformed expressions rather than guessing', () => {
    for (const bad of ['* * *', '99 * * * *', '* * * * * * *', 'a * * * *', '*/0 * * * *', '5-1 * * * *']) {
      expect(() => parseCron(bad), bad).toThrow(CronError);
    }
  });

  it('rejects an unknown timezone', () => {
    expect(() => parseCron('* * * * *', 'Mars/Olympus')).toThrow(/unknown timezone/);
  });

  it('computes the next fire time', () => {
    const s = parseCron('0 30 9 * * *', 'UTC');
    const next = nextFire(s, new Date('2026-03-10T08:00:00Z'));
    expect(next?.toISOString()).toBe('2026-03-10T09:30:00.000Z');
  });

  it('rolls to the next day when today has passed', () => {
    const s = parseCron('0 30 9 * * *', 'UTC');
    const next = nextFire(s, new Date('2026-03-10T10:00:00Z'));
    expect(next?.toISOString()).toBe('2026-03-11T09:30:00.000Z');
  });

  it('keeps a daily job at the same LOCAL time across a DST transition', () => {
    // US DST begins 2026-03-08. A 09:30 America/New_York job must stay at 09:30
    // local, which is a different UTC instant on either side.
    const s = parseCron('0 30 9 * * *', 'America/New_York');
    const before = nextFire(s, new Date('2026-03-06T20:00:00Z'))!;
    const after = nextFire(s, new Date('2026-03-09T20:00:00Z'))!;

    expect(wallClockIn('America/New_York', before).hour).toBe(9);
    expect(wallClockIn('America/New_York', before).minute).toBe(30);
    expect(wallClockIn('America/New_York', after).hour).toBe(9);
    expect(wallClockIn('America/New_York', after).minute).toBe(30);
    // Different UTC offsets: EST vs EDT.
    expect(before.getUTCHours()).not.toBe(after.getUTCHours());
  });

  it('returns null for an unsatisfiable expression instead of spinning', () => {
    expect(nextFire(parseCron('0 0 0 30 2 *', 'UTC'), new Date('2026-01-01T00:00:00Z'))).toBeNull();
  });

  it('applies Vixie OR semantics when both day fields are restricted', () => {
    // "1st of the month OR any Monday"
    const s = parseCron('0 0 0 1 * mon', 'UTC');
    const fires = firesBetween(s, new Date('2026-06-01T00:00:00Z'),
                               new Date('2026-06-30T00:00:00Z'));
    const days = fires.map((d) => d.getUTCDate());
    expect(days).toContain(8);   // a Monday
    expect(days).toContain(15);  // a Monday
    expect(fires.length).toBeGreaterThan(3);
  });

  it('supports L for the last day of the month', () => {
    const s = parseCron('0 0 0 L * *', 'UTC');
    const feb = nextFire(s, new Date('2026-02-01T00:00:00Z'));
    expect(feb?.getUTCDate()).toBe(28);   // 2026 is not a leap year
    const apr = nextFire(s, new Date('2026-04-01T00:00:00Z'));
    expect(apr?.getUTCDate()).toBe(30);
  });

  it('enumerates every fire in a window, for missed-run catch-up', () => {
    const s = parseCron('0 * * * *', 'UTC');   // hourly
    const fires = firesBetween(s, new Date('2026-01-01T00:00:00Z'),
                               new Date('2026-01-01T06:00:00Z'));
    expect(fires).toHaveLength(6);
  });
});

// ===========================================================================
describe('sessions', () => {
// ===========================================================================

  const setup = () => {
    const cortex = new Cortex(join(dir, `s-${randomBytes(4).toString('hex')}.db`));
    const warden = new Warden(cortex.ledger, PolicyEngine.from(POLICY));
    const sessions = new SessionManager(cortex.db, cortex.ledger, warden);
    const grant = warden.mintForHuman('alice', [
      { t: 'resource', patterns: ['**'] },
      { t: 'verb', verbs: ['read', 'write'] },
      { t: 'expires', atMs: Date.now() + 3600_000 },
      { t: 'calls', max: 1000 },
      { t: 'depth', max: 4 },
    ]);
    return { cortex, warden, sessions, grant };
  };

  it('reuses the main session for the same channel and principal', () => {
    const { sessions, grant } = setup();
    const budget = { usd: 1, toolCalls: 100, wallMs: 60_000 };
    const a = sessions.openMain({ channelId: 'tg', principalRef: 'u1', title: 'x', grant, budget });
    const b = sessions.openMain({ channelId: 'tg', principalRef: 'u1', title: 'x', grant, budget });
    expect(b.id).toBe(a.id);
  });

  it('a sub-session grant is a strict attenuation of its parent', () => {
    const { sessions, grant } = setup();
    const main = sessions.openMain({
      channelId: 'tg', principalRef: 'u1', title: 'main', grant,
      budget: { usd: 1, toolCalls: 100, wallMs: 600_000 },
    });
    const sub = sessions.spawnSub({
      parentId: main.id, title: 'sub',
      narrow: [{ t: 'verb', verbs: ['read'] }],
      budget: { usd: 0.2, toolCalls: 10, wallMs: 60_000 },
    });
    expect(sub.grant.isDescendantOf(main.grant)).toBe(true);
    expect(sub.grant.permitsVerb('write')).toBe(false);
    expect(main.grant.permitsVerb('write')).toBe(true);
  });

  it('sub-session budget is carved out of the parent, not added to it', () => {
    const { sessions, grant } = setup();
    const main = sessions.openMain({
      channelId: 'c', principalRef: 'u', title: 'm', grant,
      budget: { usd: 1, toolCalls: 100, wallMs: 600_000 },
    });
    sessions.spawnSub({ parentId: main.id, title: 's1',
                        budget: { usd: 0.6, toolCalls: 50, wallMs: 60_000 } });
    expect(sessions.remaining(main).usd).toBeCloseTo(0.4);

    // A second sibling cannot spend the same dollars.
    const s2 = sessions.spawnSub({ parentId: main.id, title: 's2',
                                   budget: { usd: 0.9, toolCalls: 90, wallMs: 60_000 } });
    expect(s2.budget.usd).toBeCloseTo(0.4);
  });

  it('refuses to spawn when the parent has nothing left', () => {
    const { sessions, grant } = setup();
    const main = sessions.openMain({
      channelId: 'c', principalRef: 'u', title: 'm', grant,
      budget: { usd: 0.1, toolCalls: 2, wallMs: 60_000 },
    });
    sessions.spawnSub({ parentId: main.id, title: 's1',
                        budget: { usd: 0.1, toolCalls: 2, wallMs: 30_000 } });
    expect(() => sessions.spawnSub({ parentId: main.id, title: 's2',
                                     budget: { usd: 0.1, toolCalls: 2, wallMs: 30_000 } }))
      .toThrow(SessionError);
  });

  it('closing a sub-session returns its unspent reservation', () => {
    const { sessions, grant } = setup();
    const main = sessions.openMain({
      channelId: 'c', principalRef: 'u', title: 'm', grant,
      budget: { usd: 1, toolCalls: 100, wallMs: 600_000 },
    });
    const sub = sessions.spawnSub({ parentId: main.id, title: 's',
                                    budget: { usd: 0.5, toolCalls: 50, wallMs: 60_000 } });
    expect(sessions.remaining(main).usd).toBeCloseTo(0.5, 5);  // 0.5 reserved
    sessions.charge(sub.id, { usd: 0.1, toolCalls: 5 });
    sessions.close(sub.id, 'done');
    // The sub spent 0.1 of its 0.5 reservation; the other 0.4 goes back.
    expect(sessions.remaining(main).usd).toBeCloseTo(0.9, 5);
  });

  it('enforces depth and concurrency limits', () => {
    const cortex = new Cortex(join(dir, 'depth.db'));
    const warden = new Warden(cortex.ledger, PolicyEngine.from(POLICY));
    const sessions = new SessionManager(cortex.db, cortex.ledger, warden,
      { maxDepth: 2, maxConcurrentSubs: 2, idleMs: 60_000 });
    const grant = warden.mintForHuman('a', [
      { t: 'resource', patterns: ['**'] }, { t: 'verb', verbs: ['read'] },
      { t: 'expires', atMs: Date.now() + 3600_000 }, { t: 'calls', max: 1000 },
      { t: 'depth', max: 6 },
    ]);
    const main = sessions.openMain({ channelId: 'c', principalRef: 'u', title: 'm', grant,
                                     budget: { usd: 10, toolCalls: 1000, wallMs: 600_000 } });
    const b = { usd: 0.1, toolCalls: 5, wallMs: 30_000 };

    const s1 = sessions.spawnSub({ parentId: main.id, title: 'a', budget: b });
    sessions.spawnSub({ parentId: main.id, title: 'b', budget: b });
    expect(() => sessions.spawnSub({ parentId: main.id, title: 'c', budget: b }))
      .toThrow(/live sub-sessions/);

    sessions.spawnSub({ parentId: s1.id, title: 'd', budget: b });
    const deep = sessions.spawnSub.bind(sessions);
    const s3 = sessions.children(s1.id)[0]!;
    expect(() => deep({ parentId: s3.id, title: 'e', budget: b })).toThrow(/depth/);
  });

  it('an isolated session does not inherit an interactive grant', () => {
    const { sessions, warden, cortex } = setup();
    void cortex;
    const baseline = warden.mintForHuman('system', [
      { t: 'resource', patterns: ['memory:*'] },
      { t: 'verb', verbs: ['read'] },
      { t: 'expires', atMs: Date.now() + 3600_000 },
      { t: 'calls', max: 20 }, { t: 'depth', max: 1 },
    ]);
    const job = sessions.openIsolated({
      title: 'nightly', reason: 'cron', baseline: 'cron-readonly',
      grant: baseline, budget: { usd: 0.1, toolCalls: 10, wallMs: 60_000 },
    });
    expect(job.grant.permitsVerb('write')).toBe(false);
    expect(job.grant.permitsResource('fs:write:~/anything')).toBe(false);
    expect(job.parentId).toBeNull();
    expect(job.kind).toBe('isolated');
  });

  it('closing a parent closes its children', () => {
    const { sessions, grant } = setup();
    const main = sessions.openMain({ channelId: 'c', principalRef: 'u', title: 'm', grant,
                                     budget: { usd: 5, toolCalls: 500, wallMs: 600_000 } });
    const sub = sessions.spawnSub({ parentId: main.id, title: 's',
                                    budget: { usd: 1, toolCalls: 10, wallMs: 30_000 } });
    sessions.close(main.id, 'test');
    expect(sessions.tryGet(sub.id)).toBeUndefined();
  });

  it('charging past the budget throws rather than continuing', () => {
    const { sessions, grant } = setup();
    const s = sessions.openMain({ channelId: 'c', principalRef: 'u', title: 'm', grant,
                                  budget: { usd: 0.05, toolCalls: 3, wallMs: 60_000 } });
    expect(() => sessions.charge(s.id, { usd: 0.06 })).toThrow(/exhausted/);
  });
});

// ===========================================================================
describe('outbox delivery', () => {
// ===========================================================================

  const setup = () => {
    const cortex = new Cortex(join(dir, `o-${randomBytes(4).toString('hex')}.db`));
    return { cortex, outbox: new Outbox(cortex.db, cortex.ledger) };
  };

  it('delivers in order and marks fragments delivered', async () => {
    const { outbox } = setup();
    const seen: string[] = [];
    outbox.register('ch', async (f) => { seen.push(f.body); return { ok: true }; });

    for (const b of ['a', 'b', 'c']) {
      outbox.append({ sessionId: 's1', channelId: 'ch', kind: 'text', body: b });
    }
    await outbox.pump('ch');
    expect(seen).toEqual(['a', 'b', 'c']);
    expect(outbox.stats().delivered).toBe(3);
  });

  it('preserves order when a fragment fails: nothing jumps the queue', async () => {
    const { outbox } = setup();
    const seen: string[] = [];
    let failNext = true;
    outbox.register('ch', async (f) => {
      if (f.body === 'b' && failNext) { failNext = false; return { ok: false, retryable: true }; }
      seen.push(f.body);
      return { ok: true };
    });

    for (const b of ['a', 'b', 'c']) {
      outbox.append({ sessionId: 's1', channelId: 'ch', kind: 'text', body: b });
    }
    await outbox.pump('ch');
    expect(seen).toEqual(['a']);        // stopped at b, did NOT deliver c

    await new Promise((r) => setTimeout(r, 300));
    await outbox.pump('ch');
    expect(seen).toEqual(['a', 'b', 'c']);
  });

  it('gives every fragment a stable idempotency key', () => {
    const { outbox } = setup();
    const f = outbox.append({ sessionId: 's', channelId: 'ch', kind: 'text', body: 'hello' });
    expect(f.idempotencyKey).toHaveLength(32);
    const g = outbox.append({ sessionId: 's', channelId: 'ch', kind: 'text', body: 'hello' });
    // Same content, different seq -> different key, so a genuine repeat still sends.
    expect(g.idempotencyKey).not.toBe(f.idempotencyKey);
  });

  it('survives a restart: fragments are durable before any send', async () => {
    const { cortex, outbox } = setup();
    outbox.append({ sessionId: 's1', channelId: 'ch', kind: 'text', body: 'durable' });

    // No adapter was ever registered; simulate a crash by building a new Outbox.
    const revived = new Outbox(cortex.db, cortex.ledger);
    const seen: string[] = [];
    revived.register('ch', async (f) => { seen.push(f.body); return { ok: true }; });
    await revived.pump('ch');
    expect(seen).toEqual(['durable']);
  });

  it('resumes a reconnecting client from its last seen seq', () => {
    const { outbox } = setup();
    const frs: Fragment[] = [];
    for (const b of ['1', '2', '3', '4']) {
      frs.push(outbox.append({ sessionId: 's1', channelId: 'ch', kind: 'text', body: b }));
    }
    const after = outbox.resume('s1', frs[1]!.seq);
    expect(after.map((f) => f.body)).toEqual(['3', '4']);
    expect(outbox.headSeq('s1')).toBe(frs[3]!.seq);
  });

  it('applies backpressure instead of buffering without limit', () => {
    const cortex = new Cortex(join(dir, 'bp.db'));
    const outbox = new Outbox(cortex.db, cortex.ledger, {
      maxQueued: 3, maxAttempts: 3, baseBackoffMs: 10, maxBackoffMs: 100, retainMs: 1000,
    });
    for (let i = 0; i < 3; i++) {
      outbox.append({ sessionId: 's', channelId: 'ch', kind: 'text', body: `m${i}` });
    }
    expect(() => outbox.append({ sessionId: 's', channelId: 'ch', kind: 'text', body: 'overflow' }))
      .toThrow(OutboxFull);
  });

  it('drops a fragment after maxAttempts and records why', async () => {
    const cortex = new Cortex(join(dir, 'drop.db'));
    const outbox = new Outbox(cortex.db, cortex.ledger, {
      maxQueued: 10, maxAttempts: 2, baseBackoffMs: 1, maxBackoffMs: 5, retainMs: 1000,
    });
    outbox.register('ch', async () => ({ ok: false, retryable: true, detail: 'channel down' }));
    outbox.append({ sessionId: 's', channelId: 'ch', kind: 'text', body: 'x' });

    for (let i = 0; i < 3; i++) {
      await outbox.pump('ch');
      await new Promise((r) => setTimeout(r, 12));
    }
    expect(outbox.stats().dropped).toBe(1);
    const denials = cortex.ledger.readKind('denial');
    expect(denials.some((d) => d.payload['op'] === 'outbox.dropped')).toBe(true);
  });

  it('does not retry a permanent failure', async () => {
    const { outbox } = setup();
    let attempts = 0;
    outbox.register('ch', async () => { attempts++; return { ok: false, retryable: false, detail: 'bad request' }; });
    outbox.append({ sessionId: 's', channelId: 'ch', kind: 'text', body: 'x' });

    await outbox.pump('ch');
    await outbox.pump('ch');
    expect(attempts).toBe(1);
    expect(outbox.stats().dropped).toBe(1);
  });
});

// ===========================================================================
describe('portability: no machine-specific paths', () => {
// ===========================================================================

  /*
   * The shipped config must work unchanged on any machine. A container path
   * baked into an example is the difference between `clone && run` and an hour
   * of guessing which paths were someone else's.
   */

  it('the shipped config contains no absolute machine paths', async () => {
    const raw = readFileSync('config/praxis.yaml', 'utf8');
    const absolute = raw.match(/^\s*(?:-\s*)?["']?\/(?:home|Users|root|tmp|var)\//gm) ?? [];
    expect(absolute, `absolute paths in config: ${absolute.join(', ')}`).toEqual([]);
    // Everything user-scoped is ~-relative.
    expect(raw).toMatch(/~\/\.praxis/);
    expect(raw).toMatch(/~\/praxis-workspace/);
  });

  it('the shipped config parses and every path expands to this machine', async () => {
    const { ConfigStore } = await import('../packages/gateway/src/config.js');
    const { expand } = await import('../packages/runtime/src/daemon.js');
    const cfg = ConfigStore.load('config/praxis.yaml').get();
    const home = (await import('node:os')).homedir();

    for (const p of [cfg.storage.dbPath, cfg.gateway.tokenFile, ...cfg.tools.fs.roots]) {
      const full = expand(p);
      expect(full.startsWith('/'), `${p} did not expand`).toBe(true);
      expect(full).not.toContain('~');
      if (p.startsWith('~/')) expect(full.startsWith(home)).toBe(true);
    }
  });

  it('capability patterns expand ~ so they match resolved resources', async () => {
    // A pattern left as `fs:read:~/x/**` would never match `fs:read:/home/you/x/f`,
    // so the grant would silently cover nothing.
    const { homedir } = await import('node:os');
    const { resolve } = await import('node:path');
    const expandPattern = (r: string): string => {
      const i = r.indexOf(':~/');
      return i < 0 ? r
        : r.slice(0, i + 1) + resolve(homedir(), r.slice(i + 3));
    };
    const p = expandPattern('fs:read:~/praxis-workspace/**');
    expect(p).toBe(`fs:read:${homedir()}/praxis-workspace/**`);

    const { globMatch } = await import('../packages/kernel/src/warden/capability.js');
    expect(globMatch(p, `fs:read:${homedir()}/praxis-workspace/notes.txt`)).toBe(true);
    expect(globMatch(p, 'fs:read:/etc/passwd')).toBe(false);
  });

  it('no source file hardcodes a container path', () => {
    const { execSync } = require('node:child_process') as typeof import('node:child_process');
    const hits = execSync(
      `grep -rn "/home/claude" packages bin config policy playbooks roles scripts || true`,
      { encoding: 'utf8' }).trim();
    expect(hits, `container paths found:\n${hits}`).toBe('');
  });
});
