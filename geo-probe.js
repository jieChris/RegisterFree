// 通过代理探测出口 IP 的地理位置，让账单地址生成器能挑同州城市
// 用 ip-api.com 免费接口（45 req/min/IP 限流）；按 proxyUrl 缓存 5 分钟避免重复查询
const axios = require('axios');
const { ProxyAgent } = require('proxy-agent');

const CACHE_TTL_MS = 5 * 60 * 1000;
const PROBE_TIMEOUT_MS = 8000;
// 用 HTTPS 服务，走 CONNECT 隧道；避开 cliproxy-chain.js 的 HTTP forward 分支（已知 ECONNRESET bug）
// ipwho.is 免费无 key、字段齐全（包括 region_code 州缩写和 postal 邮编）
const PROBE_URL = 'https://ipwho.is/';

const cache = new Map();

async function probeProxyIpGeo(proxyUrl) {
    const key = String(proxyUrl || '').trim();
    if (!key) return null;

    const cached = cache.get(key);
    if (cached && Date.now() - cached.ts < CACHE_TTL_MS) {
        return cached.data;
    }

    let agent;
    try {
        agent = new ProxyAgent({ getProxyForUrl: () => key });
    } catch (e) {
        return null;
    }

    try {
        const r = await axios.get(PROBE_URL, {
            httpAgent: agent,
            httpsAgent: agent,
            proxy: false,
            timeout: PROBE_TIMEOUT_MS,
            validateStatus: () => true
        });
        if (r.status === 200 && r.data && r.data.success !== false && r.data.ip) {
            const data = {
                ip: r.data.ip,
                country: r.data.country,
                countryCode: r.data.country_code,
                region: r.data.region_code,
                regionName: r.data.region,
                city: r.data.city,
                zip: r.data.postal
            };
            cache.set(key, { ts: Date.now(), data });
            return data;
        }
        return null;
    } catch (err) {
        return null;
    }
}

module.exports = { probeProxyIpGeo };
