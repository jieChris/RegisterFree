'use strict';

const { RapidApiTempGmailProvider } = require('./rapidapi-temp-gmail');

function normalizeProviderId(value) {
  const text = String(value || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (!text) return String(process.env.DEFAULT_PROVIDER || 'rapidapi_temp_gmail');
  if (['temp_gmail', 'temp_gmail_api', 'rapidapi_temp_gmail', 'rapidapi_tempgmail'].includes(text)) return 'rapidapi_temp_gmail';
  return text;
}

function createProviders() {
  const rapidapiTempGmail = new RapidApiTempGmailProvider();
  return {
    [rapidapiTempGmail.id]: rapidapiTempGmail
  };
}

function getProvider(providers, id) {
  const providerId = normalizeProviderId(id);
  const provider = providers[providerId];
  if (!provider) {
    throw new Error(`未知邮箱 provider: ${providerId}`);
  }
  return provider;
}

module.exports = {
  normalizeProviderId,
  createProviders,
  getProvider
};
