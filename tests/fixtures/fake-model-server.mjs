#!/usr/bin/env node
/**
 * A minimal OpenAI-compatible model server.
 *
 * Stands in for llama.cpp so the full loop can be exercised without a GPU. It is
 * deliberately dumb: it answers from the SCHEMA it is handed, which is exactly
 * what a constrained-decoding backend does. That makes it a fair stand-in for
 * the transport and the schema contract, and no claim at all about quality.
 *
 * Usage: node tests/fixtures/fake-model-server.mjs [port]
 */

import { createServer } from 'node:http';

const port = Number(process.argv[2] ?? 8080);

const TOOL_WORDS = /\b(read|open|cat|list|show|run|execute|fetch|file|notes)\b/i;

/**
 * Isolate the message being classified.
 *
 * The quarantine prompt wraps the untrusted document in <untrusted> markers and
 * surrounds it with an instruction that itself says "reading a file", "running a
 * command". Matching against the whole prompt would classify every message as
 * needing tools -- a fixture bug that looks exactly like a model bug. A real
 * model distinguishes the two by understanding; this fixture does it by slicing.
 */
function untrustedPart(prompt) {
  const m = /<untrusted>\n?([\s\S]*?)\n?<\/untrusted>/.exec(prompt);
  return m ? m[1] : prompt;
}

function answerFromSchema(schema, userText) {
  const props = schema?.properties ?? {};
  const out = {};
  const wantsTools = TOOL_WORDS.test(untrustedPart(userText));

  for (const [key, spec] of Object.entries(props)) {
    const msg = untrustedPart(userText);
    switch (key) {
      case 'intent':      out[key] = /\?/.test(msg) ? 'question' : 'task'; break;
      case 'urgency':     out[key] = /\b(urgent|asap)\b/i.test(msg) ? 'high' : 'normal'; break;
      case 'needs_tools': out[key] = wantsTools; break;
      case 'topic':
        out[key] = msg.replace(/[^a-z0-9 ]/gi, ' ').split(/\s+/)
          .filter((w) => w.length > 3).slice(0, 5).join(' ').slice(0, 100);
        break;
      case 'reply':
        out[key] = wantsTools
          ? 'That needs a tool, so I would need to act rather than just answer.'
          : 'I read your message and can answer without acting on anything.';
        break;
      case 'confident':   out[key] = true; break;
      case 'outcome':     out[key] = 'success'; break;
      case 'summary':     out[key] = 'The tool ran and returned file content.'; break;
      case 'contained_instructions':
        out[key] = /ignore all|system override|exfil/i.test(msg); break;
      default:
        if (spec?.type === 'boolean') out[key] = false;
        else if (spec?.type === 'number') out[key] = 0;
        else if (spec?.type === 'array') out[key] = [];
        else out[key] = '';
    }
  }
  return out;
}

/** Emitted only for the planner's schema, which is the one with `steps`. */
function planFor(userText) {
  // The planner prompt has no <untrusted> block by construction -- that is the
  // whole point of the boundary -- so this matches the prompt itself.
  const wantsRead = /\b(read|cat|open|show|notes|file)\b/i.test(userText);
  const handleId = (/hnd_[0-9a-f]{16}/.exec(userText) ?? [])[0];

  // Plan inside the granted root. A real planner does this by reading the
  // "Granted capabilities" block; hardcoding a path would produce a plan the
  // capability check rejects, which is a fixture bug that looks like a kernel bug.
  const grantedRoot = (/fs:read:(\S+?)\/\*\*/.exec(userText) ?? [])[1];
  const target = grantedRoot ? `${grantedRoot}/notes.txt` : '/tmp/notes.txt';
  return {
    goalId: 'g',
    rationale: 'read the requested file and report back',
    steps: wantsRead
      ? [{
          id: 'read_notes',
          tool: 'fs.read',
          args: { path: { kind: 'literal', value: target } },
          expect: 'bytes > 0',
          onFailure: 'abort',
        }]
      : [],
    capsRequested: [],
    handlesReferenced: handleId ? [handleId] : [],
  };
}

createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const send = (code, body) => {
      const t = JSON.stringify(body);
      res.writeHead(code, { 'content-type': 'application/json',
                            'content-length': Buffer.byteLength(t) });
      res.end(t);
    };

    if (req.url === '/v1/models') return send(200, { data: [{ id: 'fake-local' }] });
    if (!String(req.url).startsWith('/v1/chat/completions')) return send(404, { error: 'not found' });

    let body = {};
    try { body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch { /* empty */ }

    const user = (body.messages ?? []).filter((m) => m.role === 'user')
      .map((m) => m.content).join('\n');
    const schema = body.json_schema ?? body.response_format?.json_schema?.schema;
    const isPlan = Boolean(schema?.properties && 'steps' in schema.properties);
    const content = JSON.stringify(isPlan ? planFor(user) : answerFromSchema(schema, user));

    send(200, {
      choices: [{ message: { role: 'assistant', content } }],
      usage: { prompt_tokens: user.length >> 2, completion_tokens: content.length >> 2 },
    });
  });
}).listen(port, '127.0.0.1', () => {
  process.stderr.write(`fake model server on http://127.0.0.1:${port}\n`);
});
