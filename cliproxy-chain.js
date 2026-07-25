const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');
const { SocksClient } = require('socks');

const LISTEN_HOST = process.env.CLIPROXY_CHAIN_HOST || '127.0.0.1';
const LISTEN_PORT = Number(process.env.CLIPROXY_CHAIN_PORT || 18997);
const PRE_PROXY_HOST = process.env.CLIPROXY_PRE_PROXY_HOST || '127.0.0.1';
const PRE_PROXY_PORT = Number(process.env.CLIPROXY_PRE_PROXY_PORT || 7897);
const PRE_PROXY_URL = process.env.CLIPROXY_PRE_PROXY_URL || '';
const UPSTREAM_PROXY_RAW = process.env.CLIPROXY_UPSTREAM_PROXY || '';
const LOG_DIR = path.join(__dirname, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'cliproxy-chain.log');

function logLine(message) {
    const line = `[${new Date().toISOString()}] ${message}`;
    console.log(line);
    try {
        fs.mkdirSync(LOG_DIR, { recursive: true });
        fs.appendFileSync(LOG_FILE, `${line}\n`, 'utf8');
    } catch (_) { }
}

function randomSession() {
    return Math.random().toString(36).slice(2, 10);
}

// 默认 session 只用于没有传本地代理认证信息的请求。
// 正常任务会使用 http://{session}:x@127.0.0.1:18997，让每个任务拿到独立 roxy sticky session。
const FALLBACK_SESSION = randomSession();

function parseProxyUrl(raw) {
    const value = String(raw || '').trim();
    if (!value) {
        throw new Error('CLIPROXY_UPSTREAM_PROXY 未配置');
    }
    const parsed = new URL(value);
    return {
        protocol: parsed.protocol.replace(/:$/, '').toLowerCase(),
        host: parsed.hostname,
        port: Number(parsed.port || 80),
        username: decodeURIComponent(parsed.username || ''),
        password: decodeURIComponent(parsed.password || '')
    };
}

function parsePreProxyConfig() {
    const raw = String(PRE_PROXY_URL || '').trim();
    if (/^(direct|none|off)$/i.test(raw)) {
        return {
            protocol: 'direct',
            host: '',
            port: 0,
            username: '',
            password: ''
        };
    }
    if (!raw) {
        return {
            protocol: 'auto',
            host: PRE_PROXY_HOST,
            port: PRE_PROXY_PORT,
            username: '',
            password: ''
        };
    }

    const normalized = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
    const parsed = new URL(normalized);
    return {
        protocol: parsed.protocol.replace(/:$/, '').toLowerCase(),
        host: parsed.hostname,
        port: Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80)),
        username: decodeURIComponent(parsed.username || ''),
        password: decodeURIComponent(parsed.password || '')
    };
}

function basicAuth(username, password) {
    if (!username) {
        return '';
    }
    return `Proxy-Authorization: Basic ${Buffer.from(`${username}:${password}`).toString('base64')}\r\n`;
}

function parseIncomingProxyAuth(req) {
    const header = String(req.headers?.['proxy-authorization'] || '').trim();
    const match = header.match(/^Basic\s+(.+)$/i);
    if (!match) {
        return null;
    }

    try {
        const decoded = Buffer.from(match[1], 'base64').toString('utf8');
        const splitAt = decoded.indexOf(':');
        return {
            username: splitAt >= 0 ? decoded.slice(0, splitAt) : decoded,
            password: splitAt >= 0 ? decoded.slice(splitAt + 1) : ''
        };
    } catch (_) {
        return null;
    }
}

function normalizeSession(value) {
    const cleaned = String(value || '')
        .trim()
        .replace(/[^a-zA-Z0-9_-]/g, '')
        .slice(0, 48);
    return cleaned || FALLBACK_SESSION;
}

function buildUpstreamProxy(req) {
    const auth = parseIncomingProxyAuth(req);
    const session = normalizeSession(auth?.username || FALLBACK_SESSION);
    return UPSTREAM_PROXY_RAW.replace(/\{session\}/gi, session);
}

function readHeader(socket, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
        let chunks = [];
        let total = 0;
        const timer = setTimeout(() => cleanup(new Error('读取代理响应超时')), timeoutMs);

        const cleanup = (err, result) => {
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onError);
            if (err) reject(err);
            else resolve(result);
        };

        const onError = (err) => cleanup(err);
        const onData = (chunk) => {
            chunks.push(chunk);
            total += chunk.length;
            const buf = Buffer.concat(chunks, total);
            let idx = buf.indexOf('\r\n\r\n');
            let delimiterLength = 4;
            if (idx < 0) {
                idx = buf.indexOf('\n\n');
                delimiterLength = 2;
            }
            if (idx >= 0) {
                cleanup(null, {
                    header: buf.slice(0, idx + delimiterLength).toString('latin1'),
                    rest: buf.slice(idx + delimiterLength)
                });
            }
        };

        socket.on('data', onData);
        socket.on('error', onError);
    });
}

function readExactly(socket, byteCount, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
        const existing = Buffer.isBuffer(socket.__cliproxyReadBuffer)
            ? socket.__cliproxyReadBuffer
            : Buffer.alloc(0);
        if (existing.length >= byteCount) {
            socket.__cliproxyReadBuffer = existing.slice(byteCount);
            resolve(existing.slice(0, byteCount));
            return;
        }

        let chunks = existing.length ? [existing] : [];
        let total = existing.length;
        socket.__cliproxyReadBuffer = Buffer.alloc(0);
        const timer = setTimeout(() => cleanup(new Error('读取 SOCKS 响应超时')), timeoutMs);

        const cleanup = (err, result) => {
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onError);
            if (err) reject(err);
            else resolve(result);
        };

        const onError = (err) => cleanup(err);
        const onData = (chunk) => {
            chunks.push(chunk);
            total += chunk.length;
            if (total >= byteCount) {
                const buf = Buffer.concat(chunks, total);
                const wanted = buf.slice(0, byteCount);
                const rest = buf.slice(byteCount);
                socket.__cliproxyReadBuffer = rest;
                cleanup(null, wanted);
            }
        };

        socket.on('data', onData);
        socket.on('error', onError);
    });
}

function firstHeaderLine(header) {
    return String(header || '').split(/\r?\n/)[0] || 'unknown';
}

function isSocksProxy(upstream) {
    return /^socks/.test(String(upstream?.protocol || ''));
}

function parseHostPort(target, defaultPort = 443) {
    const value = String(target || '');
    const idx = value.lastIndexOf(':');
    if (idx > 0) {
        return {
            host: value.slice(0, idx),
            port: Number(value.slice(idx + 1) || defaultPort)
        };
    }
    return { host: value, port: defaultPort };
}

function parseHttpTarget(req) {
    const hostHeader = String(req.headers.host || '');
    const fallback = hostHeader ? `http://${hostHeader}` : 'http://localhost';
    const targetUrl = new URL(String(req.url || '/'), fallback);
    return {
        host: targetUrl.hostname,
        port: Number(targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80)),
        path: `${targetUrl.pathname || '/'}${targetUrl.search || ''}`
    };
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function connectViaSocksProxyServer(proxy, destination) {
    const { socket } = await SocksClient.createConnection({
        command: 'connect',
        timeout: 20000,
        proxy: {
            host: proxy.host,
            port: proxy.port,
            type: proxy.protocol === 'socks4' ? 4 : 5,
            userId: proxy.username || undefined,
            password: proxy.password || undefined
        },
        destination
    });
    socket.setNoDelay(true);
    return socket;
}

async function connectViaSocks(upstream, destination) {
    const socket = await connectToProxyServer(upstream);
    if (upstream.protocol === 'socks4') {
        socket.destroy();
        throw new Error('链式 preproxy 暂不支持 socks4 上游，请使用 socks5');
    }
    await connectSocks5OverSocket(socket, upstream, destination);
    return socket;
}

function isRetryableProxyConnectError(error) {
    const message = String(error?.message || error || '');
    return /SOCKS|认证失败|读取.*超时|timed out|timeout|ECONNRESET|ECONNABORTED|EPIPE|ended by the other party|socket/i.test(message);
}

async function connectViaSocksWithRetry(upstream, destination, label = '') {
    let lastError = null;
    const maxAttempts = Number(process.env.CLIPROXY_CONNECT_RETRIES || 3) || 3;
    for (let attempt = 1; attempt <= Math.max(1, maxAttempts); attempt += 1) {
        try {
            return await connectViaSocks(upstream, destination);
        } catch (error) {
            lastError = error;
            if (attempt >= maxAttempts || !isRetryableProxyConnectError(error)) {
                break;
            }
            logLine(`[connect:retry] ${label || `${destination.host}:${destination.port}`} attempt=${attempt}/${maxAttempts} -> ${error.message}`);
            await sleep(350 * attempt);
        }
    }
    throw lastError;
}

async function connectViaHttpProxy(proxy, destination) {
    const socket = net.connect(proxy.port, proxy.host);
    socket.setNoDelay(true);
    await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            socket.destroy();
            reject(new Error('HTTP preproxy connect timed out'));
        }, 20000);
        socket.once('connect', () => {
            clearTimeout(timer);
            resolve();
        });
        socket.once('error', (error) => {
            clearTimeout(timer);
            reject(error);
        });
    });

    const target = `${destination.host}:${destination.port}`;
    socket.write(
        `CONNECT ${target} HTTP/1.1\r\n`
        + `Host: ${target}\r\n`
        + basicAuth(proxy.username, proxy.password)
        + `Proxy-Connection: Keep-Alive\r\n\r\n`
    );
    const response = await readHeader(socket);
    if (!/^HTTP\/\d(?:\.\d)?\s+2\d\d/i.test(response.header)) {
        socket.destroy();
        throw new Error(`HTTP preproxy ${firstHeaderLine(response.header) || 'bad status'}`);
    }
    if (response.rest && response.rest.length) {
        socket.unshift(response.rest);
    }
    return socket;
}

async function connectDirect(destination) {
    const socket = net.connect(destination.port, destination.host);
    socket.setNoDelay(true);
    await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            socket.destroy();
            reject(new Error('direct upstream connect timed out'));
        }, 20000);
        socket.once('connect', () => {
            clearTimeout(timer);
            resolve();
        });
        socket.once('error', (error) => {
            clearTimeout(timer);
            reject(error);
        });
    });
    return socket;
}

async function connectSocks5OverSocket(socket, upstream, destination) {
    const hasAuth = Boolean(upstream.username || upstream.password);
    socket.write(Buffer.from([0x05, 0x01, hasAuth ? 0x02 : 0x00]));
    const method = await readExactly(socket, 2);
    if (method[0] !== 0x05 || method[1] === 0xff) {
        throw new Error(`SOCKS5 上游握手失败: ${method.toString('hex')}`);
    }

    if (method[1] === 0x02) {
        const username = Buffer.from(String(upstream.username || ''), 'utf8');
        const password = Buffer.from(String(upstream.password || ''), 'utf8');
        if (username.length > 255 || password.length > 255) {
            throw new Error('SOCKS5 用户名或密码过长');
        }
        socket.write(Buffer.concat([
            Buffer.from([0x01, username.length]),
            username,
            Buffer.from([password.length]),
            password
        ]));
        const auth = await readExactly(socket, 2);
        if (auth[1] !== 0x00) {
            throw new Error(`SOCKS5 上游认证失败: ${auth.toString('hex')}`);
        }
    } else if (method[1] !== 0x00) {
        throw new Error(`SOCKS5 上游不支持的认证方式: ${method[1]}`);
    }

    const host = Buffer.from(String(destination.host || ''), 'utf8');
    if (!host.length || host.length > 255) {
        throw new Error('SOCKS5 目标主机为空或过长');
    }
    const port = Buffer.alloc(2);
    port.writeUInt16BE(Number(destination.port || 443), 0);
    socket.write(Buffer.concat([
        Buffer.from([0x05, 0x01, 0x00, 0x03, host.length]),
        host,
        port
    ]));

    const head = await readExactly(socket, 4);
    if (head[0] !== 0x05 || head[1] !== 0x00) {
        throw new Error(`SOCKS5 上游 CONNECT 失败: ${head.toString('hex')}`);
    }
    if (head[3] === 0x01) {
        await readExactly(socket, 4);
    } else if (head[3] === 0x03) {
        const length = await readExactly(socket, 1);
        await readExactly(socket, length[0]);
    } else if (head[3] === 0x04) {
        await readExactly(socket, 16);
    } else {
        throw new Error(`SOCKS5 上游返回未知地址类型: ${head[3]}`);
    }
    await readExactly(socket, 2);
}

async function connectToProxyServer(upstream) {
    const preproxy = parsePreProxyConfig();
    const destination = {
        host: upstream.host,
        port: upstream.port
    };

    let socket;
    if (preproxy.protocol === 'auto') {
        try {
            socket = await connectViaSocksProxyServer({ ...preproxy, protocol: 'socks5' }, destination);
        } catch (error) {
            logLine(`[preproxy:auto] socks5://${preproxy.host}:${preproxy.port} failed (${error.message}); trying http`);
            socket = await connectViaHttpProxy({ ...preproxy, protocol: 'http' }, destination);
        }
    } else if (preproxy.protocol === 'direct') {
        socket = await connectDirect(destination);
    } else if (isSocksProxy(preproxy)) {
        socket = await connectViaSocksProxyServer(preproxy, destination);
    } else if (preproxy.protocol === 'http' || preproxy.protocol === 'https') {
        socket = await connectViaHttpProxy(preproxy, destination);
    } else {
        throw new Error(`不支持的 CLIPROXY_PRE_PROXY_URL 协议: ${preproxy.protocol}`);
    }

    return socket;
}

async function connectToCliproxy(req) {
    const upstream = parseProxyUrl(buildUpstreamProxy(req));
    const socket = await connectToProxyServer(upstream);
    return { socket, upstream };
}

function sendBadGateway(socket, message) {
    if (!socket.destroyed) {
        socket.end(`HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n${message}`);
    }
}

function attachSocketErrorHandler(socket, label) {
    if (!socket || socket.__cliproxyErrorHandlerAttached) {
        return;
    }
    socket.__cliproxyErrorHandlerAttached = true;
    socket.on('error', (error) => {
        const message = error?.message || String(error);
        if (!/ECONNRESET|EPIPE|socket hang up/i.test(message)) {
            logLine(`[socket:error] ${label} -> ${message}`);
        }
    });
}

const server = http.createServer(async (req, res) => {
    let upstreamSocket = null;
    try {
        const upstream = parseProxyUrl(buildUpstreamProxy(req));
        let requestLine = `${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`;
        if (isSocksProxy(upstream)) {
            const target = parseHttpTarget(req);
            upstreamSocket = await connectViaSocksWithRetry(upstream, { host: target.host, port: target.port }, `${req.method}:${target.host}:${target.port}`);
            requestLine = `${req.method} ${target.path} HTTP/${req.httpVersion}\r\n`;
        } else {
            const connected = await connectToCliproxy(req);
            upstreamSocket = connected.socket;
        }
        attachSocketErrorHandler(req.socket, `client:${req.method}:${req.url}`);
        attachSocketErrorHandler(res.socket, `response:${req.method}:${req.url}`);
        attachSocketErrorHandler(upstreamSocket, `upstream:${req.method}:${req.url}`);
        const headers = Object.entries(req.headers)
            .filter(([key]) => !/^proxy-/i.test(key))
            .map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(', ') : value}`)
            .join('\r\n');
        upstreamSocket.write(
            requestLine
            + `${headers}\r\n`
            + (isSocksProxy(upstream) ? '' : basicAuth(upstream.username, upstream.password))
            + `Proxy-Connection: close\r\n\r\n`
        );
        req.pipe(upstreamSocket, { end: true });
        upstreamSocket.pipe(res.socket, { end: true });
    } catch (error) {
        logLine(`[request:error] ${req.method} ${req.url} -> ${error.message}`);
        if (upstreamSocket) upstreamSocket.destroy();
        if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
        }
        res.end(`cliproxy-chain error: ${error.message}`);
    }
});

server.on('connect', async (req, clientSocket, head) => {
    let upstreamSocket = null;
    try {
        const target = req.url;
        const upstream = parseProxyUrl(buildUpstreamProxy(req));
        if (isSocksProxy(upstream)) {
            const destination = parseHostPort(target, 443);
            upstreamSocket = await connectViaSocksWithRetry(upstream, destination, `CONNECT:${target}`);
            attachSocketErrorHandler(clientSocket, `client-connect:${target}`);
            attachSocketErrorHandler(upstreamSocket, `upstream-connect:${target}`);
            clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: pplus-cliproxy-chain\r\n\r\n');
            if (head && head.length) upstreamSocket.write(head);
            upstreamSocket.pipe(clientSocket);
            clientSocket.pipe(upstreamSocket);
            return;
        }
        const connected = await connectToCliproxy(req);
        upstreamSocket = connected.socket;
        attachSocketErrorHandler(clientSocket, `client-connect:${target}`);
        attachSocketErrorHandler(upstreamSocket, `upstream-connect:${target}`);
        upstreamSocket.write(
            `CONNECT ${target} HTTP/1.1\r\n`
            + `Host: ${target}\r\n`
            + basicAuth(upstream.username, upstream.password)
            + `Proxy-Connection: Keep-Alive\r\n\r\n`
        );
        const response = await readHeader(upstreamSocket);
        if (!/^HTTP\/\d(?:\.\d)?\s+2\d\d/i.test(response.header)) {
            logLine(`[connect:bad-status] ${target} -> ${firstHeaderLine(response.header)}`);
            sendBadGateway(clientSocket, firstHeaderLine(response.header) || 'Cliproxy CONNECT failed');
            upstreamSocket.destroy();
            return;
        }

        clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: pplus-cliproxy-chain\r\n\r\n');
        if (head && head.length) upstreamSocket.write(head);
        if (response.rest && response.rest.length) clientSocket.write(response.rest);
        upstreamSocket.pipe(clientSocket);
        clientSocket.pipe(upstreamSocket);
    } catch (error) {
        logLine(`[connect:error] ${req.url} -> ${error.message}`);
        if (upstreamSocket) upstreamSocket.destroy();
        sendBadGateway(clientSocket, `cliproxy-chain error: ${error.message}`);
    }
});

server.on('clientError', (err, socket) => {
    sendBadGateway(socket, err.message);
});

server.on('error', (error) => {
    logLine(`[server:error] ${error.stack || error.message}`);
});

process.on('uncaughtException', (error) => {
    logLine(`[uncaughtException] ${error.stack || error.message}`);
});

process.on('unhandledRejection', (reason) => {
    const message = reason instanceof Error ? (reason.stack || reason.message) : String(reason);
    logLine(`[unhandledRejection] ${message}`);
});

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
    const preproxy = parsePreProxyConfig();
    logLine(`[cliproxy-chain] listening on http://${LISTEN_HOST}:${LISTEN_PORT}, preproxy=${preproxy.protocol}://${preproxy.host}:${preproxy.port}`);
});
