/**
 * Filesystem jail.
 *
 * Confines a skill or session to a set of roots. The hard part is not the
 * prefix check -- it is that a prefix check on the *requested* path is worthless:
 *
 *   1. `../` traversal            -> resolved by path.resolve
 *   2. symlink escape             -> only realpath catches this
 *   3. TOCTOU                     -> the path is a symlink when checked and a
 *                                    different one when opened
 *   4. hardlink to an outside file-> same inode, different path
 *   5. deep-link inside a root     -> `~/Documents/.ssh` should still be denied
 *
 * The approach here: resolve the FULL realpath of the deepest existing ancestor,
 * verify containment against realpath'd roots, then for writes open with `O_NOFOLLOW`
 * on the final component so a symlink swapped in after the check fails the open
 * rather than escaping. That closes (1), (2) and narrows (3) to a window that
 * cannot be exploited through the final component.
 *
 * Deny-list is applied to the RESOLVED path, so `~/Documents/link-to-dotssh`
 * is denied by what it points at, not by what it is called.
 */

import { realpath, lstat, open, mkdir } from 'node:fs/promises';
import { constants as FS } from 'node:fs';
import { resolve, dirname, sep, isAbsolute, relative, basename } from 'node:path';
import { homedir } from 'node:os';
import { PraxisError } from '../../kernel/src/errors.js';

export class JailEscape extends PraxisError {
  override readonly name = 'JailEscape';
  constructor(message: string, readonly attempted: string, readonly resolved: string | null) {
    super(message);
  }
}

export interface JailConfig {
  /** Absolute paths (after ~ expansion). A skill sees nothing outside these. */
  readonly roots: readonly string[];
  /** Glob-ish suffixes/segments denied even inside a root. */
  readonly deny: readonly string[];
  readonly maxFileBytes: number;
  readonly followSymlinks: boolean;
}

/**
 * Denied everywhere, regardless of configuration. These are the paths whose
 * disclosure converts a file-read bug into total account compromise, so they are
 * not left to a user's allowlist discipline.
 */
export const ALWAYS_DENY: readonly string[] = [
  '.ssh', '.gnupg', '.aws', '.kube', '.docker/config.json',
  '.config/gh', '.config/gcloud', '.azure',
  '.netrc', '.pgpass', '.npmrc', '.pypirc', '.git-credentials',
  '.local/share/keyrings', '.password-store', '.mozilla', '.thunderbird',
  'Library/Keychains', 'Library/Application Support/Google/Chrome/Default/Login Data',
  'AppData/Roaming/Mozilla', 'AppData/Local/Google/Chrome/User Data',
  '.praxis',                       // the agent's own ledger and capability store
  'id_rsa', 'id_ed25519', 'id_ecdsa', '.env',
];

export const DEFAULT_JAIL: JailConfig = {
  roots: [],
  deny: ALWAYS_DENY,
  maxFileBytes: 16 * 1024 * 1024,
  followSymlinks: false,
};

export function expandHome(p: string): string {
  if (p === '~') return homedir();
  if (p.startsWith('~/')) return resolve(homedir(), p.slice(2));
  return p;
}

export class FsJail {
  private readonly roots: string[] = [];
  private readonly deny: string[];
  private prepared = false;

  constructor(private readonly cfg: JailConfig) {
    this.deny = [...new Set([...ALWAYS_DENY, ...cfg.deny])].map((d) => d.toLowerCase());
  }

  /** Resolve roots to their real paths once, so a moved symlink cannot widen the jail. */
  async prepare(): Promise<void> {
    if (this.prepared) return;
    for (const r of this.cfg.roots) {
      const abs = expandHome(r);
      if (!isAbsolute(abs)) throw new JailEscape(`jail root '${r}' is not absolute`, r, null);
      try {
        this.roots.push(await realpath(abs));
      } catch {
        // A root that does not exist yet is created rather than silently
        // ignored: silently dropping it would make the jail wider than declared
        // in every later comparison.
        await mkdir(abs, { recursive: true, mode: 0o700 });
        this.roots.push(await realpath(abs));
      }
    }
    this.prepared = true;
  }

  get rootList(): readonly string[] { return this.roots; }

  /**
   * Validate a path for reading or writing.
   *
   * Returns the resolved absolute path. Throws JailEscape otherwise.
   * `mustExist: false` is used for writes, where the leaf may not exist yet but
   * every existing ancestor must still be inside the jail.
   */
  async resolvePath(requested: string, opts: { mustExist: boolean }): Promise<string> {
    if (!this.prepared) await this.prepare();
    if (this.roots.length === 0) {
      throw new JailEscape('no filesystem roots are granted to this session', requested, null);
    }

    const expanded = expandHome(requested);
    // NUL bytes truncate paths in some syscall layers; reject rather than sanitise.
    if (expanded.includes('\0')) {
      throw new JailEscape('path contains a NUL byte', requested, null);
    }

    const target = isAbsolute(expanded) ? resolve(expanded) : resolve(this.roots[0]!, expanded);

    // Walk up to the deepest ancestor that exists and realpath THAT, so symlinks
    // anywhere along the chain are resolved -- including in directories the
    // caller does not name explicitly.
    let probe = target;
    const missing: string[] = [];
    // eslint-disable-next-line no-constant-condition
    while (true) {
      try {
        const real = await realpath(probe);
        const full = missing.length ? resolve(real, ...missing.reverse()) : real;
        this.assertInside(full, requested);
        this.assertNotDenied(full, requested);

        if (opts.mustExist && missing.length > 0) {
          throw new JailEscape(`path does not exist: ${requested}`, requested, full);
        }

        if (!this.cfg.followSymlinks && missing.length === 0) {
          const st = await lstat(target).catch(() => null);
          if (st?.isSymbolicLink()) {
            throw new JailEscape(
              `refusing to follow symlink (followSymlinks is off): ${requested}`, requested, full);
          }
        }
        return full;
      } catch (e) {
        if (e instanceof JailEscape) throw e;
        const parent = dirname(probe);
        if (parent === probe) {
          throw new JailEscape(`cannot resolve any ancestor of ${requested}`, requested, null);
        }
        missing.push(basename(probe));
        probe = parent;
      }
    }
  }

  private assertInside(full: string, requested: string): void {
    const ok = this.roots.some((root) => {
      if (full === root) return true;
      const rel = relative(root, full);
      return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
    });
    if (!ok) {
      throw new JailEscape(
        `path escapes the jail: resolves to ${full}, which is outside ` +
          `[${this.roots.join(', ')}]`, requested, full);
    }
  }

  private assertNotDenied(full: string, requested: string): void {
    const lower = full.toLowerCase();
    const segments = lower.split(sep);
    for (const d of this.deny) {
      const dSegs = d.split('/');
      // Match a contiguous run of path segments, so `.ssh` denies `.ssh/id_rsa`
      // and `a/.ssh/b`, but not a file merely named `myssh`.
      for (let i = 0; i + dSegs.length <= segments.length; i++) {
        if (dSegs.every((s, j) => segments[i + j] === s)) {
          throw new JailEscape(
            `path matches the deny-list entry '${d}' after resolution`, requested, full);
        }
      }
    }
  }

  /**
   * Open a file for writing with O_NOFOLLOW on the final component.
   *
   * This is what closes the TOCTOU window: between resolvePath and open, an
   * attacker with write access to the directory could replace the leaf with a
   * symlink to /etc/passwd. O_NOFOLLOW makes that open fail with ELOOP.
   */
  async openForWrite(full: string, append: boolean): Promise<Awaited<ReturnType<typeof open>>> {
    const flags = (append ? FS.O_APPEND : FS.O_TRUNC) | FS.O_CREAT | FS.O_WRONLY | FS.O_NOFOLLOW;
    try {
      return await open(full, flags, 0o600);
    } catch (e) {
      const err = e as NodeJS.ErrnoException;
      if (err.code === 'ELOOP') {
        throw new JailEscape(
          `final path component is a symlink; refusing to write through it (TOCTOU guard)`,
          full, full);
      }
      throw e;
    }
  }

  async openForRead(full: string): Promise<Awaited<ReturnType<typeof open>>> {
    const flags = FS.O_RDONLY | (this.cfg.followSymlinks ? 0 : FS.O_NOFOLLOW);
    try {
      return await open(full, flags);
    } catch (e) {
      const err = e as NodeJS.ErrnoException;
      if (err.code === 'ELOOP') {
        throw new JailEscape(`refusing to read through a symlink`, full, full);
      }
      throw e;
    }
  }

  get maxBytes(): number { return this.cfg.maxFileBytes; }
}
