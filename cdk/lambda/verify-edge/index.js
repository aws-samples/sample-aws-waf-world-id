'use strict';

const crypto = require('crypto');
const https = require('https');
const { SecretsManagerClient, GetSecretValueCommand } = require('@aws-sdk/client-secrets-manager');
const { SSMClient, GetParametersCommand } = require('@aws-sdk/client-ssm');

const COOKIE_NAME = 'worldid_session';
const SESSION_DURATION_MS = 5 * 60 * 1000; // 5 minutes

// Fetch configuration from Secrets Manager + SSM Parameter Store (cached after cold start)
const smClient = new SecretsManagerClient({ region: 'us-east-1' });
const ssmClient = new SSMClient({ region: 'us-east-1' });
let _config = null;

async function getConfig() {
  if (_config) return _config;
  try {
    const [secretResult, paramsResult] = await Promise.all([
      smClient.send(new GetSecretValueCommand({
        SecretId: 'proof-of-human/session-secret',
      })),
      ssmClient.send(new GetParametersCommand({
        Names: ['/proof-of-human/worldid-app-id', '/proof-of-human/worldid-action'],
      })),
    ]);

    const params = {};
    for (const p of paramsResult.Parameters) {
      params[p.Name] = p.Value;
    }

    _config = {
      SECRET_KEY: secretResult.SecretString,
      APP_ID: params['/proof-of-human/worldid-app-id'] || 'app_UNKNOWN',
      ACTION: params['/proof-of-human/worldid-action'] || 'suspiciousrequest',
    };
    return _config;
  } catch (e) {
    console.error('Failed to fetch configuration:', e.message);
    return null;
  }
}

// Sign a token with HMAC-SHA256
function signToken(data, secretKey) {
  const payload = JSON.stringify(data);
  const signature = crypto
    .createHmac('sha256', secretKey)
    .update(payload)
    .digest('base64url');
  return Buffer.from(payload).toString('base64url') + '.' + signature;
}

// Make HTTPS request
function httpsRequest(options, data) {
  return new Promise((resolve, reject) => {
    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', chunk => body += chunk);
      res.on('end', () => {
        try {
          resolve({ statusCode: res.statusCode, body: JSON.parse(body) });
        } catch (e) {
          resolve({ statusCode: res.statusCode, body });
        }
      });
    });

    req.on('error', reject);
    req.setTimeout(25000, () => {
      req.destroy();
      reject(new Error('Request timeout'));
    });
    if (data) req.write(data);
    req.end();
  });
}

// Verify World ID proof
async function verifyWorldIdProof(proof, config) {
  const body = {
    nullifier_hash: proof.nullifier_hash,
    merkle_root: proof.merkle_root,
    proof: proof.proof,
    verification_level: proof.verification_level,
    action: config.ACTION,
  };

  if (proof.signal_hash) {
    body.signal_hash = proof.signal_hash;
  }

  const payload = JSON.stringify(body);

  const options = {
    hostname: 'developer.worldcoin.org',
    port: 443,
    path: `/api/v2/verify/${config.APP_ID}`,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payload),
      'User-Agent': 'WorldID-Verifier/1.0',
      'Accept': 'application/json',
    },
  };

  return httpsRequest(options, payload);
}

// Create JSON response
function jsonResponse(statusCode, body, extraHeaders = {}) {
  return {
    status: String(statusCode),
    statusDescription: statusCode === 200 ? 'OK' : 'Bad Request',
    headers: {
      'content-type': [{ key: 'Content-Type', value: 'application/json' }],
      'cache-control': [{ key: 'Cache-Control', value: 'no-store, no-cache, must-revalidate' }],
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  };
}

exports.handler = async (event) => {
  const request = event.Records[0].cf.request;
  const method = request.method;

  // No CORS needed — challenge page and verify endpoint are same-origin (same CloudFront distribution)
  if (method === 'OPTIONS') {
    return jsonResponse(204, '');
  }

  // Only allow POST
  if (method !== 'POST') {
    return jsonResponse(405, { error: 'Method not allowed' });
  }

  // Reject non-JSON content types to prevent simple cross-origin requests
  const contentType = request.headers['content-type']?.[0]?.value || '';
  if (!contentType.includes('application/json')) {
    return jsonResponse(400, { error: 'Content-Type must be application/json' });
  }

  // Load configuration from Secrets Manager + SSM
  const config = await getConfig();
  if (!config) {
    return jsonResponse(500, { error: 'Configuration unavailable' });
  }

  try {
    // Parse request body (Lambda@Edge Origin Request has body in request.body)
    let bodyContent = '';
    if (request.body && request.body.data) {
      bodyContent = request.body.encoding === 'base64'
        ? Buffer.from(request.body.data, 'base64').toString('utf8')
        : request.body.data;
    }

    let parsedBody;
    try {
      parsedBody = JSON.parse(bodyContent || '{}');
    } catch (e) {
      return jsonResponse(400, { error: 'Invalid JSON body' });
    }

    const { proof, originalUri } = parsedBody;

    if (!proof) {
      return jsonResponse(400, { error: 'Missing proof' });
    }

    // Verify with World ID API
    console.log('Verifying World ID proof...');
    const verifyResult = await verifyWorldIdProof(proof, config);
    console.log('World ID verification result:', JSON.stringify(verifyResult));

    if (verifyResult.statusCode !== 200) {
      console.error('World ID verification failed:', JSON.stringify(verifyResult.body));
      return jsonResponse(400, { error: 'Verification failed' });
    }

    // Create session token
    const sessionData = {
      verified: true,
      nullifier_hash: proof.nullifier_hash,
      verification_level: proof.verification_level,
      exp: Date.now() + SESSION_DURATION_MS,
    };
    const sessionToken = signToken(sessionData, config.SECRET_KEY);

    // Set cookie
    const cookieExpiry = new Date(sessionData.exp).toUTCString();
    const cookieValue = `${COOKIE_NAME}=${sessionToken}; Path=/; Expires=${cookieExpiry}; SameSite=Lax; Secure; HttpOnly`;

    // Validate redirect URI — only allow relative paths
    let safeUri = originalUri || '/';
    if (typeof safeUri !== 'string' || !safeUri.startsWith('/') || safeUri.startsWith('//')) {
      safeUri = '/';
    }

    return jsonResponse(200, {
      success: true,
      message: 'Verification successful',
      redirectUri: safeUri,
    }, {
      'set-cookie': [{ key: 'Set-Cookie', value: cookieValue }],
    });

  } catch (error) {
    console.error('Error:', error);
    return jsonResponse(500, { error: 'Internal server error' });
  }
};
