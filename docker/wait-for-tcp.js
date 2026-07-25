const net = require('net');

const host = process.argv[2];
const port = Number(process.argv[3] || 3306);
const timeoutSeconds = Number(process.argv[4] || 120);

if (!host) {
  process.exit(0);
}

const deadline = Date.now() + Math.max(1, timeoutSeconds) * 1000;
let attempt = 0;

function probe() {
  attempt += 1;
  const socket = new net.Socket();
  let settled = false;

  const finish = (ok) => {
    if (settled) return;
    settled = true;
    socket.destroy();
    if (ok) {
      console.log(`[docker] TCP ready: ${host}:${port}`);
      process.exit(0);
    }
    if (Date.now() >= deadline) {
      console.error(`[docker] Timed out waiting for ${host}:${port}`);
      process.exit(1);
    }
    if (attempt === 1 || attempt % 5 === 0) {
      console.log(`[docker] Waiting for ${host}:${port}...`);
    }
    setTimeout(probe, 1000);
  };

  socket.setTimeout(1500);
  socket.once('connect', () => finish(true));
  socket.once('timeout', () => finish(false));
  socket.once('error', () => finish(false));
  socket.connect(port, host);
}

probe();
