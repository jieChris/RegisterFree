const crypto = require('crypto');

const usedPaypalSignupEmails = new Set();
const PAYPAL_SIGNUP_EMAIL_STRATEGIES = Object.freeze(['gmail', 'hotmail', 'outlook', 'mainstream']);
const MAINSTREAM_PAYPAL_SIGNUP_DOMAINS = Object.freeze(['gmail.com', 'hotmail.com', 'outlook.com']);

const FIRST_NAMES = [
    'alex', 'andrew', 'ben', 'brandon', 'brian', 'chris', 'daniel', 'david',
    'eric', 'jason', 'kevin', 'mark', 'matt', 'michael', 'nick', 'ryan',
    'sarah', 'emily', 'jessica', 'lauren', 'megan', 'rachel', 'amanda', 'nicole'
];

const LAST_NAMES = [
    'adams', 'baker', 'bennett', 'brooks', 'carter', 'clark', 'cooper', 'evans',
    'foster', 'gray', 'hall', 'harris', 'jackson', 'kelly', 'king', 'lee',
    'martin', 'mitchell', 'parker', 'reed', 'rivera', 'scott', 'turner', 'walker'
];

function randomItem(items) {
    return items[crypto.randomInt(0, items.length)];
}

function randomDigits(length) {
    let value = '';
    for (let index = 0; index < length; index += 1) {
        value += String(crypto.randomInt(0, 10));
    }
    return value;
}

function normalizeGmailLocalPart(value) {
    return String(value || '')
        .toLowerCase()
        .replace(/[^a-z0-9.]+/g, '')
        .replace(/\.{2,}/g, '.')
        .replace(/^\.+|\.+$/g, '')
        .slice(0, 30);
}

function normalizePaypalSignupEmailStrategy(value) {
    const normalized = String(value || '').trim().toLowerCase();
    return PAYPAL_SIGNUP_EMAIL_STRATEGIES.includes(normalized) ? normalized : 'gmail';
}

function resolvePaypalSignupEmailDomain(strategy) {
    const normalized = normalizePaypalSignupEmailStrategy(strategy);
    if (normalized === 'hotmail') {
        return 'hotmail.com';
    }
    if (normalized === 'outlook') {
        return 'outlook.com';
    }
    if (normalized === 'mainstream') {
        return randomItem(MAINSTREAM_PAYPAL_SIGNUP_DOMAINS);
    }
    return 'gmail.com';
}

function buildHumanLikeLocalPart() {
    const first = randomItem(FIRST_NAMES);
    const last = randomItem(LAST_NAMES);
    const year = String(1978 + crypto.randomInt(0, 28));
    const shortDigits = randomDigits(crypto.randomInt(2, 5));
    const suffix = crypto.randomBytes(2).toString('hex');
    const patterns = [
        `${first}.${last}${shortDigits}`,
        `${first}${last}${year.slice(2)}`,
        `${first}${last[0]}${year}${shortDigits.slice(0, 2)}`,
        `${first}.${last[0]}${shortDigits}${suffix}`,
        `${first}${last}${shortDigits}${suffix.slice(0, 2)}`
    ];
    const localPart = normalizeGmailLocalPart(randomItem(patterns));
    return localPart.length >= 8 ? localPart : `${first}${last}${shortDigits}`;
}

function generateUniquePaypalGmailEmail() {
    return generateUniquePaypalSignupEmail('gmail');
}

function generateUniquePaypalSignupEmail(strategy) {
    const domain = resolvePaypalSignupEmailDomain(
        strategy
        || process.env.PAYPAL_SIGNUP_EMAIL_STRATEGY
        || process.env.PPLUS_PAYPAL_SIGNUP_EMAIL_STRATEGY
        || 'gmail'
    );
    for (let attempt = 0; attempt < 100; attempt += 1) {
        const email = `${buildHumanLikeLocalPart()}@${domain}`;
        if (!usedPaypalSignupEmails.has(email)) {
            usedPaypalSignupEmails.add(email);
            return email;
        }
    }

    const fallback = `${buildHumanLikeLocalPart()}${Date.now().toString(36)}${process.pid}@${domain}`;
    usedPaypalSignupEmails.add(fallback);
    return fallback;
}

module.exports = {
    generateUniquePaypalGmailEmail,
    generateUniquePaypalSignupEmail,
    normalizePaypalSignupEmailStrategy
};
