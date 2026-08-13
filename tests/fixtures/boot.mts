import { PraxisDaemon } from '../../packages/runtime/src/daemon.js';

const daemon = new PraxisDaemon({
  configPath: 'config/praxis.yaml',
  quarantineModel: {
    id: 'test-quarantine',
    async extract({ untrusted }) {
      const t = String(untrusted);
      return { json: { intent: t.includes('?') ? 'question' : 'task',
                       topic: 'inbound', urgency: 'normal' },
               confidence: 0.9, costUsd: 0 };
    },
  },
  approvals: { async request() { return { decision: 'granted', by: 'test' }; } },
});

const { host, port, token } = await daemon.start();
console.log(JSON.stringify({ host, port, token }));
// A bare `stdin.resume()` does not hold the loop when stdin is closed (as it is
// for a backgrounded process), so keep an explicit handle open.
const keepAlive = setInterval(() => {}, 1 << 30);
const shutdown = async () => { clearInterval(keepAlive); await daemon.stop(); process.exit(0); };
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
