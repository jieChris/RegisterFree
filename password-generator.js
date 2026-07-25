const crypto = require('crypto');

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const GROUPS = [UPPER, LOWER, DIGITS];
const ALL = GROUPS.join('');

function pick(chars) {
    return chars[crypto.randomInt(0, chars.length)];
}

function shuffle(chars) {
    for (let i = chars.length - 1; i > 0; i -= 1) {
        const j = crypto.randomInt(0, i + 1);
        [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars;
}

function hasAdjacentRepeat(value) {
    return /(.)\1/.test(String(value || ''));
}

function isSafeAccountPassword(value) {
    const password = String(value || '');
    return password.length >= 12
        && password.length <= 20
        && /^[A-Za-z0-9]+$/.test(password)
        && /[A-Z]/.test(password)
        && /[a-z]/.test(password)
        && /\d/.test(password)
        && !hasAdjacentRepeat(password);
}

function generateSafeAccountPassword(length = 16) {
    const size = Math.max(12, Math.min(20, Number(length) || 16));

    for (let attempt = 0; attempt < 50; attempt += 1) {
        const chars = GROUPS.map((group) => pick(group));
        while (chars.length < size) {
            chars.push(pick(ALL));
        }

        const password = shuffle(chars).join('');
        if (isSafeAccountPassword(password)) {
            return password;
        }
    }

    const fallback = ['A', 'a', '2'];
    while (fallback.length < size) {
        let next = pick(ALL);
        while (next === fallback[fallback.length - 1]) {
            next = pick(ALL);
        }
        fallback.push(next);
    }
    return fallback.join('');
}

module.exports = {
    generateSafeAccountPassword,
    isSafeAccountPassword
};
