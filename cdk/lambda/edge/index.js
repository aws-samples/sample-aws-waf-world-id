'use strict';

const crypto = require('crypto');
const { SecretsManagerClient, GetSecretValueCommand } = require('@aws-sdk/client-secrets-manager');

const COOKIE_NAME = 'worldid_session';

// Fetch session secret from Secrets Manager (cached after cold start)
const smClient = new SecretsManagerClient({ region: 'us-east-1' });
let _secretKey = null;

async function getSecretKey() {
  if (_secretKey) return _secretKey;
  try {
    const result = await smClient.send(new GetSecretValueCommand({
      SecretId: 'proof-of-human/session-secret',
    }));
    _secretKey = result.SecretString;
    return _secretKey;
  } catch (e) {
    console.error('Failed to fetch session secret:', e.message);
    return null;
  }
}

// Verify and decode a signed token
function verifyToken(token, secretKey) {
  try {
    const [payloadB64, signature] = token.split('.');
    if (!payloadB64 || !signature) return null;

    const payload = Buffer.from(payloadB64, 'base64url').toString();
    const expectedSig = crypto
      .createHmac('sha256', secretKey)
      .update(payload)
      .digest('base64url');

    const sigBuf = Buffer.from(signature);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

    const data = JSON.parse(payload);
    if (!data.exp || typeof data.exp !== 'number' || Date.now() > data.exp) return null;

    return data;
  } catch (e) {
    return null;
  }
}

// Parse cookies from header
function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;

  cookieHeader.split(';').forEach(cookie => {
    const [name, ...rest] = cookie.trim().split('=');
    if (name) cookies[name] = rest.join('=');
  });
  return cookies;
}

exports.handler = async (event) => {
  const request = event.Records[0].cf.request;
  const headers = request.headers;

  // Check for WAF bot-activity header
  const botActivityHeader = headers['x-amzn-waf-bot-activity'];
  const isBotActivity = botActivityHeader && botActivityHeader[0]?.value === 'true';

  // If header is not set, pass through
  if (!isBotActivity) {
    return request;
  }

  // Fetch session secret for cookie verification (cached after cold start)
  const secretKey = await getSecretKey();
  if (!secretKey) {
    // Can't verify cookies; fail closed — redirect to challenge
    console.error('Session secret unavailable; redirecting to challenge');
    const originalUri = request.uri + (request.querystring ? '?' + request.querystring : '');
    return {
      status: '302',
      statusDescription: 'Found',
      headers: {
        'location': [{ key: 'Location', value: '/challenge?returnTo=' + encodeURIComponent(originalUri) }],
        'cache-control': [{ key: 'Cache-Control', value: 'no-store, no-cache, must-revalidate' }],
      },
      body: '',
    };
  }

  // Parse cookies
  const cookieHeader = headers.cookie?.[0]?.value;
  const cookies = parseCookies(cookieHeader);

  // Check World ID session cookie
  const sessionToken = cookies[COOKIE_NAME];
  if (sessionToken) {
    const session = verifyToken(sessionToken, secretKey);
    if (session && session.verified) {
      return request;
    }
  }

  // Need verification — redirect to challenge page
  const originalUri = request.uri + (request.querystring ? '?' + request.querystring : '');

  return {
    status: '302',
    statusDescription: 'Found',
    headers: {
      'location': [{ key: 'Location', value: '/challenge?returnTo=' + encodeURIComponent(originalUri) }],
      'cache-control': [{ key: 'Cache-Control', value: 'no-store, no-cache, must-revalidate' }],
    },
    body: '',
  };
};
