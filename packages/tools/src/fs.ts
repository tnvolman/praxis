/**
 * Real filesystem tools, registered with the kernel.
 *
 * Every write is REVERSIBLE: the prior contents are snapshotted into the saga's
 * compensator state before the write lands, so an undo restores the exact bytes.
 * Cheap for the sizes an agent touches, and it converts "the agent overwrote my
 * file" from a disaster into a button.
 */

import { readFile, stat, readdir, rename, unlink, mkdir } from 'node:fs/promises';
import { join, dirname, basename } from 'node:path';
import { randomBytes } from 'node:crypto';
import type { ToolDescriptor } from '../../kernel/src/kernel.js';
import { FsJail, JailEscape } from './fsjail.js';
import { EffectDenied } from '../../kernel/src/errors.js';

export interface FsToolOptions {
  readonly jail: FsJail;
  /** Where prior contents are kept so a write can be undone. */
  readonly trashDir: string;
}

interface WriteCompState {
  readonly path: string;
  readonly hadPrior: boolean;
  readonly backupPath: string | null;
}

export function createFsTools(opts: FsToolOptions): ToolDescriptor[] {
  const { jail, trashDir } = opts;

  const read: ToolDescriptor = {
    name: 'fs.read',
    sinkId: 'fs:workspace',
    verb: 'read',
    reversible: true,
    sideEffectClass: 'pure',
    externallyVisible: false,
    sig: '(path: string, encoding?: "utf8"|"base64") -> { content, bytes, path }',
    async execute(args) {
      const path = requireString(args, 'path');
      const full = await jail.resolvePath(path, { mustExist: true });

      const st = await stat(full);
      if (st.isDirectory()) {
        throw new EffectDenied(`'${path}' is a directory; use fs.list`, 'policy');
      }
      if (st.size > jail.maxBytes) {
        throw new EffectDenied(
          `file is ${st.size} bytes, over the ${jail.maxBytes} limit`, 'policy');
      }

      const fh = await jail.openForRead(full);
      try {
        const buf = await fh.readFile();
        const encoding = args['encoding'] === 'base64' ? 'base64' : 'utf8';
        return {
          output: { content: buf.toString(encoding), bytes: buf.length, path: full, encoding },
        };
      } finally {
        await fh.close();
      }
    },
  };

  const list: ToolDescriptor = {
    name: 'fs.list',
    sinkId: 'fs:workspace',
    verb: 'read',
    reversible: true,
    sideEffectClass: 'pure',
    externallyVisible: false,
    sig: '(path: string) -> { entries: [{name, kind, bytes}] }',
    async execute(args) {
      const full = await jail.resolvePath(requireString(args, 'path'), { mustExist: true });
      const items = await readdir(full, { withFileTypes: true });

      const entries = [];
      for (const it of items) {
        // A directory listing must not disclose the existence of denied paths.
        try {
          await jail.resolvePath(join(full, it.name), { mustExist: true });
        } catch (e) {
          if (e instanceof JailEscape) continue;
          throw e;
        }
        const kind = it.isDirectory() ? 'dir' : it.isSymbolicLink() ? 'symlink' : 'file';
        let bytes = 0;
        if (kind === 'file') bytes = (await stat(join(full, it.name)).catch(() => ({ size: 0 }))).size;
        entries.push({ name: it.name, kind, bytes });
      }
      return { output: { path: full, entries, count: entries.length } };
    },
  };

  const write: ToolDescriptor = {
    name: 'fs.write',
    sinkId: 'fs:workspace',
    verb: 'write',
    reversible: true,
    sideEffectClass: 'local_mutating',
    externallyVisible: false,
    sig: '(path: string, content: string, append?: boolean) -> { path, bytes }',

    async preview(args) {
      const path = requireString(args, 'path');
      const content = requireString(args, 'content');
      const full = await jail.resolvePath(path, { mustExist: false });
      const prior = await readFile(full, 'utf8').catch(() => null);
      return {
        creates: prior === null ? [full] : [],
        modifies: prior === null ? [] : [full],
        deletes: [],
        bytesBefore: prior?.length ?? 0,
        bytesAfter: args['append'] === true ? (prior?.length ?? 0) + content.length : content.length,
        reversible: true,
      };
    },

    async execute(args) {
      const path = requireString(args, 'path');
      const content = requireString(args, 'content');
      const append = args['append'] === true;

      const full = await jail.resolvePath(path, { mustExist: false });
      if (Buffer.byteLength(content) > jail.maxBytes) {
        throw new EffectDenied(`content exceeds the ${jail.maxBytes} byte limit`, 'policy');
      }

      await mkdir(dirname(full), { recursive: true, mode: 0o700 });

      // Snapshot BEFORE mutating, so the compensator is valid the instant the
      // write lands rather than a moment later.
      let backupPath: string | null = null;
      let hadPrior = false;
      const priorFh = await jail.openForRead(full).catch(() => null);
      if (priorFh) {
        try {
          const prior = await priorFh.readFile();
          hadPrior = true;
          await mkdir(trashDir, { recursive: true, mode: 0o700 });
          backupPath = join(trashDir, `${basename(full)}.${randomBytes(6).toString('hex')}.bak`);
          const bfh = await (await import('node:fs/promises')).open(backupPath, 'wx', 0o600);
          try { await bfh.writeFile(prior); } finally { await bfh.close(); }
        } finally {
          await priorFh.close();
        }
      }

      const fh = await jail.openForWrite(full, append);
      try {
        await fh.writeFile(content);
      } finally {
        await fh.close();
      }

      const comp: WriteCompState = { path: full, hadPrior, backupPath };
      return { output: { path: full, bytes: Buffer.byteLength(content), append }, compState: comp };
    },

    async compensate(state) {
      const s = state as WriteCompState | null;
      if (!s) return;
      if (!s.hadPrior) { await unlink(s.path).catch(() => {}); return; }
      if (s.backupPath) await rename(s.backupPath, s.path);
    },
  };

  const remove: ToolDescriptor = {
    name: 'fs.delete',
    sinkId: 'fs:workspace',
    verb: 'delete',
    reversible: true,
    sideEffectClass: 'local_mutating',
    externallyVisible: false,
    sig: '(path: string) -> { path }',
    async execute(args) {
      const full = await jail.resolvePath(requireString(args, 'path'), { mustExist: true });
      await mkdir(trashDir, { recursive: true, mode: 0o700 });
      // Move to trash rather than unlink: delete stays reversible, which keeps
      // its risk score low enough to not demand a hard approval every time.
      const backupPath = join(trashDir, `${basename(full)}.${randomBytes(6).toString('hex')}.deleted`);
      await rename(full, backupPath);
      return { output: { path: full, recoverable: true },
               compState: { path: full, hadPrior: true, backupPath } satisfies WriteCompState };
    },
    async compensate(state) {
      const s = state as WriteCompState | null;
      if (s?.backupPath) await rename(s.backupPath, s.path);
    },
  };

  return [read, list, write, remove];
}

function requireString(args: Readonly<Record<string, unknown>>, key: string): string {
  const v = args[key];
  if (typeof v !== 'string') {
    throw new EffectDenied(`argument '${key}' must be a string, got ${typeof v}`, 'policy');
  }
  return v;
}
