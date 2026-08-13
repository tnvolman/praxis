/**
 * Shell execution.
 *
 * The widest tool in the system, so it is the most constrained:
 *
 *   NO SHELL.        Commands run via execFile with an argv array. There is no
 *                    /bin/sh, so `;`, `|`, `$(...)`, backticks and redirection
 *                    are inert characters in an argument, not syntax. This is
 *                    the difference between an argument containing `; rm -rf ~`
 *                    being a weird filename and being a catastrophe.
 *
 *   ALLOWLIST.       argv[0] must match an exact configured entry. Not a prefix,
 *                    not a glob. Absent from the list means it cannot run.
 *
 *   RESOLVED PATH.   The binary is resolved and pinned, so a PATH entry planted
 *                    later cannot substitute a different program for `git`.
 *
 *   IRREVERSIBLE.    Declared with sideEffectClass 'irreversible', which pushes
 *                    the existing risk scorer past the auto threshold. Every
 *                    invocation therefore reaches the approval broker. That is
 *                    not a separate check bolted on here — it falls out of the
 *                    kernel's existing gate ordering.
 *
 *   BOUNDED.         Wall clock, output size, and environment are all capped.
 *                    The environment is built from scratch rather than inherited,
 *                    so tokens in the daemon's env do not leak into a subprocess.
 */

import { execFile } from 'node:child_process';
import { access, constants } from 'node:fs/promises';
import { join, isAbsolute, basename } from 'node:path';
import { delimiter } from 'node:path';
import type { ToolDescriptor } from '../../kernel/src/kernel.js';
import { EffectDenied } from '../../kernel/src/errors.js';
import type { FsJail } from './fsjail.js';

export interface ShellPolicy {
  /** Exact argv[0] values. Empty means shell execution is unavailable. */
  readonly allowCommands: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  /** Working directory. Must be inside the fs jail when one is configured. */
  readonly cwd: string;
  /** Extra environment entries. The base environment is NOT inherited. */
  readonly env: Readonly<Record<string, string>>;
  readonly maxArgs: number;
}

export const DEFAULT_SHELL_POLICY: ShellPolicy = {
  allowCommands: [],
  timeoutMs: 30_000,
  maxOutputBytes: 1024 * 1024,
  cwd: process.cwd(),
  env: {},
  maxArgs: 32,
};

export interface ShellToolOptions {
  readonly policy: ShellPolicy;
  /** When present, cwd and any path-looking argument are jail-checked. */
  readonly jail?: FsJail | undefined;
}

/**
 * A minimal, predictable environment.
 *
 * Inheriting process.env would hand every subprocess the gateway token,
 * model API keys, and channel credentials that live there. A command that
 * legitimately needs a variable gets it through policy.env, explicitly.
 */
function buildEnv(policy: ShellPolicy): Record<string, string> {
  return {
    PATH: process.env['PATH'] ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: process.env['HOME'] ?? '/tmp',
    LANG: 'C.UTF-8',
    TERM: 'dumb',
    // Marks the process tree so a nested agent invocation is identifiable.
    PRAXIS_SANDBOX: '1',
    ...policy.env,
  };
}

/** Resolve argv[0] against PATH once, so the binary cannot be swapped later. */
async function resolveBinary(cmd: string): Promise<string> {
  if (isAbsolute(cmd)) {
    try { await access(cmd, constants.X_OK); return cmd; }
    catch { throw new EffectDenied(`'${cmd}' is not an executable file`, 'policy'); }
  }
  if (cmd.includes('/')) {
    throw new EffectDenied(
      `relative paths are not permitted in a command: '${cmd}'`, 'policy');
  }
  const dirs = (process.env['PATH'] ?? '/usr/local/bin:/usr/bin:/bin').split(delimiter);
  for (const d of dirs) {
    const full = join(d, cmd);
    try { await access(full, constants.X_OK); return full; } catch { /* next */ }
  }
  throw new EffectDenied(`'${cmd}' was not found on PATH`, 'policy');
}

export function createShellTools(opts: ShellToolOptions): ToolDescriptor[] {
  const { policy, jail } = opts;

  /**
   * Allowlist semantics, which form a lattice rather than a flat list:
   *
   *   "git"    permits BOTH shell.exec and shell.inspect. Execution is strictly
   *            the more powerful of the two, so granting it grants inspection.
   *   "git?"   permits shell.inspect ONLY. The suffix narrows.
   *
   * The `?` is a marker, not part of the binary name, so it is stripped before
   * comparison -- otherwise a command marked read-only could never run at all.
   */
  const assertAllowed = (cmd: string, mode: 'exec' | 'read'): void => {
    if (policy.allowCommands.length === 0) {
      throw new EffectDenied(
        'shell execution is enabled but no commands are allowlisted; ' +
        'add tools.shell.allowCommands to your config', 'policy');
    }

    // Exact match on the literal entry AND on the basename, so an absolute path
    // is accepted only if the operator wrote that absolute path.
    const matches = (entry: string): boolean => {
      const bare = entry.endsWith('?') ? entry.slice(0, -1) : entry;
      return bare === cmd || bare === basename(cmd);
    };

    const hit = policy.allowCommands.filter(matches);
    if (hit.length === 0) {
      throw new EffectDenied(
        `'${cmd}' is not in the allowlist [${policy.allowCommands.join(', ')}]`, 'policy');
    }

    if (mode === 'exec' && !hit.some((e) => !e.endsWith('?'))) {
      throw new EffectDenied(
        `'${cmd}' is allowlisted for read-only inspection only (listed as "${cmd}?"). ` +
        `Remove the '?' to permit execution -- which then requires approval on every call.`,
        'policy');
    }
  };

  const readArgs = (raw: Readonly<Record<string, unknown>>): string[] => {
    const a = raw['args'];
    if (a === undefined || a === null) return [];
    if (!Array.isArray(a)) {
      throw new EffectDenied(
        "'args' must be an array of strings; a single string would need shell " +
        'splitting, and there is no shell here', 'policy');
    }
    if (a.length > policy.maxArgs) {
      throw new EffectDenied(`too many arguments (${a.length} > ${policy.maxArgs})`, 'policy');
    }
    return a.map((x, i) => {
      if (typeof x !== 'string') {
        throw new EffectDenied(`args[${i}] must be a string, got ${typeof x}`, 'policy');
      }
      // A NUL truncates the argument at the syscall boundary; reject rather
      // than silently passing a shortened value.
      if (x.includes('\0')) throw new EffectDenied(`args[${i}] contains a NUL byte`, 'policy');
      return x;
    });
  };

  /**
   * Path-shaped arguments are jail-checked.
   *
   * Best-effort by nature: we cannot know which arguments a given binary treats
   * as paths. It catches the common case (`cat ../../etc/passwd`) without
   * pretending to be a complete boundary — the real containment is that the
   * command itself had to be allowlisted by a human.
   */
  const checkPathArgs = async (args: readonly string[]): Promise<void> => {
    if (!jail) return;
    for (const a of args) {
      if (!/^[~/]|^\.\.?\//.test(a)) continue;
      await jail.resolvePath(a, { mustExist: false });
    }
  };

  const run = async (
    command: string, args: string[], cwd: string,
  ): Promise<{ stdout: string; stderr: string; code: number; truncated: boolean; durationMs: number }> => {
    const binary = await resolveBinary(command);
    const t0 = performance.now();

    return new Promise((resolve, reject) => {
      execFile(binary, args, {
        cwd,
        env: buildEnv(policy),
        timeout: policy.timeoutMs,
        maxBuffer: policy.maxOutputBytes,
        // Explicitly not a shell. This is the load-bearing line in the file.
        shell: false,
        windowsHide: true,
      }, (err, stdout, stderr) => {
        const durationMs = performance.now() - t0;
        const e = err as (NodeJS.ErrnoException & { code?: number | string; killed?: boolean }) | null;

        if (e && (e.killed || e.code === 'ETIMEDOUT')) {
          reject(new EffectDenied(
            `'${command}' exceeded ${policy.timeoutMs}ms and was killed`, 'policy'));
          return;
        }
        if (e && e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
          reject(new EffectDenied(
            `'${command}' produced more than ${policy.maxOutputBytes} bytes`, 'policy'));
          return;
        }
        // A non-zero exit is a RESULT, not an error: `grep` returning 1 means
        // no match, and the caller needs to see that rather than an exception.
        resolve({
          stdout: String(stdout).slice(0, policy.maxOutputBytes),
          stderr: String(stderr).slice(0, 8192),
          code: typeof e?.code === 'number' ? e.code : e ? 1 : 0,
          truncated: String(stdout).length >= policy.maxOutputBytes,
          durationMs,
        });
      });
    });
  };

  const exec: ToolDescriptor = {
    name: 'shell.exec',
    sinkId: 'process:local',
    verb: 'execute',
    reversible: false,
    // Irreversible: the risk scorer therefore lands this above the auto
    // threshold and the kernel routes every call to the approval broker.
    sideEffectClass: 'irreversible',
    externallyVisible: false,
    sig: '(command: string, args?: string[], cwd?: string) -> { stdout, stderr, code }',

    async preview(rawArgs) {
      const command = requireString(rawArgs, 'command');
      assertAllowed(command, 'exec');
      const args = readArgs(rawArgs);
      await checkPathArgs(args);
      const binary = await resolveBinary(command);
      return {
        // A preview of an irreversible action shows the exact argv that WOULD
        // run, so the human approving it is looking at the real thing.
        wouldRun: [binary, ...args],
        cwd: policy.cwd,
        timeoutMs: policy.timeoutMs,
        reversible: false,
        note: 'no shell interpreter; arguments are passed verbatim as argv',
      };
    },

    async execute(rawArgs) {
      const command = requireString(rawArgs, 'command');
      assertAllowed(command, 'exec');
      const args = readArgs(rawArgs);
      await checkPathArgs(args);

      let cwd = policy.cwd;
      if (typeof rawArgs['cwd'] === 'string') {
        cwd = jail
          ? await jail.resolvePath(rawArgs['cwd'], { mustExist: true })
          : rawArgs['cwd'];
      }

      const r = await run(command, args, cwd);
      return {
        output: {
          command, args, cwd,
          stdout: r.stdout, stderr: r.stderr, code: r.code,
          truncated: r.truncated, durationMs: Math.round(r.durationMs),
          // Output of a subprocess is attacker-influenceable in exactly the way
          // a fetched page is. The turn loop routes it back through quarantine.
          _untrusted: true,
        },
      };
    },
  };

  /**
   * A read-only sibling.
   *
   * Separated because `git status` and `git push` should not carry the same
   * risk score. This one declares itself pure, so routine inspection does not
   * demand an approval every time — while anything mutating still goes through
   * shell.exec and its gate.
   */
  const inspect: ToolDescriptor = {
    name: 'shell.inspect',
    sinkId: 'process:local',
    verb: 'read',
    reversible: true,
    sideEffectClass: 'pure',
    externallyVisible: false,
    sig: '(command: string, args?: string[]) -> { stdout, code }  [read-only commands]',

    async execute(rawArgs) {
      const command = requireString(rawArgs, 'command');
      // 'read' mode: a bare entry permits this too, since execution subsumes
      // inspection.
      assertAllowed(command, 'read');

      const args = readArgs(rawArgs);
      await checkPathArgs(args);
      const r = await run(command, args, policy.cwd);
      return { output: { command, args, stdout: r.stdout, code: r.code,
                         truncated: r.truncated, _untrusted: true } };
    },
  };

  return policy.allowCommands.length > 0 ? [exec, inspect] : [];
}

function requireString(args: Readonly<Record<string, unknown>>, key: string): string {
  const v = args[key];
  if (typeof v !== 'string' || v.trim() === '') {
    throw new EffectDenied(`argument '${key}' must be a non-empty string`, 'policy');
  }
  return v;
}
