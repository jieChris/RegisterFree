// 内置美国账单地址生成器
// 当卡资产与 .env 都没有提供账单地址时，按此模块生成一套真实可用的美国地址。
// 数据均为真实 USPS 城市-州-邮编对应表，街道名取美国常见街道排行榜，姓名取美国 SSA Top 100。

const TAX_FREE_STATE_CODES = new Set(['DE', 'MT', 'NH', 'OR']);

// 严格自动生成池只保留免州销售税且地方税规则更稳定的州。
// AK 虽无州销售税，但地方税规则分散，容易让算税接口抖动，默认不放入自动池。
const CITY_STATE_ZIP = [
    ['Wilmington', 'DE', '19801'],
    ['Dover', 'DE', '19901'],
    ['Newark', 'DE', '19711'],
    ['New Castle', 'DE', '19720'],
    ['Middletown', 'DE', '19709'],
    ['Portland', 'OR', '97204'],
    ['Eugene', 'OR', '97401'],
    ['Salem', 'OR', '97301'],
    ['Bend', 'OR', '97701'],
    ['Beaverton', 'OR', '97005'],
    ['Manchester', 'NH', '03101'],
    ['Nashua', 'NH', '03060'],
    ['Concord', 'NH', '03301'],
    ['Dover', 'NH', '03820'],
    ['Portsmouth', 'NH', '03801'],
    ['Billings', 'MT', '59101'],
    ['Missoula', 'MT', '59802'],
    ['Bozeman', 'MT', '59715'],
    ['Helena', 'MT', '59601'],
    ['Great Falls', 'MT', '59401']
];

const STREET_NAMES = [
    'Main', 'Oak', 'Pine', 'Maple', 'Cedar', 'Elm', 'Park', 'Hill', 'Lake', 'River',
    'Spring', 'Sunset', 'Lincoln', 'Jefferson', 'Madison', 'Washington', 'Jackson', 'Adams',
    'Franklin', 'Wilson', 'Highland', 'Forest', 'Ridge', 'Valley', 'Meadow', 'Birch',
    'Willow', 'Cherry', 'Walnut', 'Chestnut', 'Hickory', 'Magnolia', 'Sycamore', 'Dogwood',
    'Church', 'School', 'Market', 'Center', 'Court', 'Garden'
];

const STREET_SUFFIXES = ['St', 'Ave', 'Rd', 'Blvd', 'Dr', 'Ln', 'Way', 'Ct', 'Pl'];

const FIRST_NAMES = [
    'James', 'John', 'Robert', 'Michael', 'William', 'David', 'Richard', 'Joseph',
    'Thomas', 'Charles', 'Christopher', 'Daniel', 'Matthew', 'Anthony', 'Mark', 'Donald',
    'Steven', 'Paul', 'Andrew', 'Joshua', 'Kenneth', 'Kevin', 'Brian', 'George',
    'Mary', 'Patricia', 'Jennifer', 'Linda', 'Elizabeth', 'Barbara', 'Susan', 'Jessica',
    'Sarah', 'Karen', 'Nancy', 'Lisa', 'Margaret', 'Betty', 'Sandra', 'Ashley',
    'Kimberly', 'Emily', 'Donna', 'Michelle', 'Carol', 'Amanda', 'Melissa', 'Deborah'
];

const LAST_NAMES = [
    'Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis',
    'Rodriguez', 'Martinez', 'Hernandez', 'Lopez', 'Gonzalez', 'Wilson', 'Anderson',
    'Thomas', 'Taylor', 'Moore', 'Jackson', 'Martin', 'Lee', 'Perez', 'Thompson',
    'White', 'Harris', 'Sanchez', 'Clark', 'Ramirez', 'Lewis', 'Robinson', 'Walker',
    'Young', 'Allen', 'King', 'Wright', 'Scott', 'Torres', 'Nguyen', 'Hill',
    'Flores', 'Green', 'Adams', 'Nelson', 'Baker', 'Hall', 'Rivera', 'Campbell'
];

function pick(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
}

function randomInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
}

function normalizeStateCode(value) {
    return String(value || '').trim().toUpperCase();
}

function normalizeCityName(value) {
    return String(value || '').trim().replace(/\s+/g, ' ');
}

function normalizeZip(value) {
    return String(value || '').replace(/\D/g, '').slice(0, 5);
}

function isTaxFreeBillingState(value) {
    return TAX_FREE_STATE_CODES.has(normalizeStateCode(value));
}

function findCityStateZipRow(value = {}) {
    const city = normalizeCityName(value.city).toLowerCase();
    const state = normalizeStateCode(value.state);
    const zip = normalizeZip(value.zip);
    if (!city || !state || !zip) return null;
    return CITY_STATE_ZIP.find((row) => (
        row[0].toLowerCase() === city
        && row[1] === state
        && row[2] === zip
    )) || null;
}

function findCityStateRow(value = {}) {
    const city = normalizeCityName(value.city).toLowerCase();
    const state = normalizeStateCode(value.state);
    if (!city || !state) return null;
    return CITY_STATE_ZIP.find((row) => (
        row[0].toLowerCase() === city
        && row[1] === state
    )) || null;
}

function isKnownCityStateZip(value = {}) {
    return Boolean(findCityStateZipRow(value));
}

function assertUsTaxFreeBillingAddress(value = {}) {
    const country = String(value.country || 'US').trim().toUpperCase();
    if (country !== 'US') {
        throw new Error(`billing country must be US, got ${country || '(empty)'}`);
    }
    if (!String(value.address || '').trim()) {
        throw new Error('billing street address is empty');
    }
    const row = findCityStateZipRow(value);
    if (!row) {
        const actual = `${normalizeCityName(value.city) || '(empty)'}, ${normalizeStateCode(value.state) || '(empty)'} ${normalizeZip(value.zip) || '(empty)'}`;
        throw new Error(`billing city/state/zip is not in the tax-free whitelist: ${actual}`);
    }
    return {
        city: row[0],
        state: row[1],
        zip: row[2],
        country: 'US'
    };
}

function stripDisallowedBillingFields(existing = {}) {
    const state = normalizeStateCode(existing.state);
    if (!state || isTaxFreeBillingState(state)) {
        return { ...existing };
    }
    return {
        name: existing.name || '',
        country: existing.country || 'US'
    };
}

// 按州索引城市池，让 preferred.state 命中时能从同州城市挑
const CITY_BY_STATE = (() => {
    const idx = {};
    for (const row of CITY_STATE_ZIP) {
        const state = row[1];
        if (!idx[state]) idx[state] = [];
        idx[state].push(row);
    }
    return idx;
})();

// 返回一套完整的美国账单地址（每次调用结果不同）
// preferred = { state?, city?, zip? } —— 命中时尽量同州/同城
function generateUsBillingAddress(preferred = {}) {
    let row = null;

    if (preferred.city && preferred.state && preferred.zip) {
        row = findCityStateZipRow(preferred);
    }

    if (!row && preferred.city && isTaxFreeBillingState(preferred.state)) {
        row = findCityStateRow(preferred);
    }

    if (!row && isTaxFreeBillingState(preferred.state)) {
        const stateCode = normalizeStateCode(preferred.state);
        const stateRows = CITY_BY_STATE[stateCode];
        if (stateRows && stateRows.length) {
            row = pick(stateRows);
        }
    }

    if (!row) {
        row = pick(CITY_STATE_ZIP);
    }

    const [city, state, zip] = row;
    const streetNumber = randomInt(100, 9999);
    const streetName = pick(STREET_NAMES);
    const streetSuffix = pick(STREET_SUFFIXES);
    const firstName = pick(FIRST_NAMES);
    const lastName = pick(LAST_NAMES);

    return {
        name: `${firstName} ${lastName}`,
        address: `${streetNumber} ${streetName} ${streetSuffix}`,
        city,
        state,
        zip,
        country: 'US'
    };
}

// Complete a billing record from the internal whitelist. Dirty or mismatched
// location fragments are replaced as a complete city/state/zip set.
function fillMissingBilling(existing = {}, preferred = null) {
    const safeExisting = stripDisallowedBillingFields(existing);
    const preferredSafe = { ...(preferred || {}) };
    const existingRow = findCityStateZipRow(safeExisting);
    if (existingRow) {
        preferredSafe.city = existingRow[0];
        preferredSafe.state = existingRow[1];
        preferredSafe.zip = existingRow[2];
    } else if (isTaxFreeBillingState(safeExisting.state)) {
        preferredSafe.state = normalizeStateCode(safeExisting.state);
    }
    const generated = generateUsBillingAddress(preferredSafe);
    const keepExistingAddress = Boolean(existingRow && safeExisting.address);
    const result = {
        name: safeExisting.name || generated.name,
        address: keepExistingAddress ? safeExisting.address : generated.address,
        city: existingRow ? existingRow[0] : generated.city,
        state: existingRow ? existingRow[1] : generated.state,
        zip: existingRow ? existingRow[2] : generated.zip,
        country: 'US'
    };
    assertUsTaxFreeBillingAddress(result);
    return result;
}

// Probe the proxy only as a preference signal. The final address still comes
// from the internal US tax-free whitelist, never from an unchecked geo payload.
async function buildBillingFromProxy(existing = {}, proxyUrl = '') {
    // 已有完整免税州街道地址，没必要 probe；非免税州（尤其 NY）直接忽略并重新生成。
    if (existing && existing.address && isTaxFreeBillingState(existing.state)) {
        return fillMissingBilling(existing, null);
    }
    if (existing && existing.address && existing.state && !isTaxFreeBillingState(existing.state)) {
        console.warn(`⚠️ [billing] 已配置账单州 ${normalizeStateCode(existing.state)} 非免税州，已忽略并重新生成免税州地址。`);
    }

    let geo = null;
    if (proxyUrl) {
        try {
            const { probeProxyIpGeo } = require('./geo-probe');
            geo = await probeProxyIpGeo(proxyUrl);
        } catch (_) {
            geo = null;
        }
    }

    // 探测成功 + 美国免税州 IP：直接用 probe 返回的真实 city/state/zip。
    // 非免税州出口不再采用，避免 NY/CA/TX 等州触发算税失败。
    if (geo && geo.countryCode === 'US' && isTaxFreeBillingState(geo.region) && geo.city && geo.zip) {
        // ipwho.is 偶尔返回 ZIP+4 (31201-1662) 格式，Stripe 部分表单只认 5 位
        const zip5 = String(geo.zip).replace(/\D/g, '').slice(0, 5);
        const probed = fillMissingBilling(existing, {
            city: geo.city,
            state: geo.region,
            zip: zip5
        });
        console.log(`📍 [billing] 代理出口 ${geo.city}, ${geo.region} ${zip5} (IP=${geo.ip})，账单采用免税州白名单匹配地址 ${probed.city}, ${probed.state} ${probed.zip}。`);
        return probed;
    }

    if (geo && geo.countryCode === 'US' && geo.region && !isTaxFreeBillingState(geo.region)) {
        console.warn(`⚠️ [billing] 代理出口在 ${geo.city || '?'}, ${geo.region}，非免税州，账单改用免税州地址。`);
    }

    if (geo && geo.countryCode && geo.countryCode !== 'US') {
        console.warn(`⚠️ [billing] 代理出口 IP 在 ${geo.countryCode}（${geo.city || '?'}），账单仍用免税州地址。`);
    }

    return fillMissingBilling(existing, null);
}

module.exports = {
    generateUsBillingAddress,
    fillMissingBilling,
    buildBillingFromProxy,
    isKnownCityStateZip,
    assertUsTaxFreeBillingAddress
};
