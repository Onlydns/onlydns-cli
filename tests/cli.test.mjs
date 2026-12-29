import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import {
  runCli,
  parseArgs,
  formatRecordsTable,
  formatDnssecStatus,
  formatTsigKeysList,
  formatDomainTsigPermissions,
  setApiKey,
  getApiKey,
  getStoredApiToken,
  loadConfig,
  clearConfig,
  getConfigFilePath,
} from '../dist/index.js';

function createCapture() {
  const stdoutLines = [];
  const stderrLines = [];
  return {
    stdout: (msg) => stdoutLines.push(String(msg)),
    stderr: (msg) => stderrLines.push(String(msg)),
    getStdout: () => stdoutLines.join('\n'),
    getStderr: () => stderrLines.join('\n'),
  };
}

test('CLI argument parser handles flags and subcommands correctly', () => {
  const parsed = parseArgs([
    '--api-key', 'custom_key',
    '--json',
    '--timeout', '45',
    'records',
    'add',
    'example.com',
    '--name', 'api',
    '--type', 'A',
    '--value', '192.0.2.1',
    '--value', '192.0.2.2',
    '--ttl', '300',
  ]);

  assert.equal(parsed.command, 'records');
  assert.equal(parsed.action, 'add');
  assert.equal(parsed.apiKey, 'custom_key');
  assert.equal(parsed.json, true);
  assert.equal(parsed.timeout, 45);
  assert.deepEqual(parsed.positionals, ['example.com']);
  assert.equal(parsed.options.name, 'api');
  assert.equal(parsed.options.type, 'A');
  assert.deepEqual(parsed.options.value, ['192.0.2.1', '192.0.2.2']);
  assert.equal(parsed.options.ttl, 300);

  const parsedTsig = parseArgs([
    'tsig',
    'set-permissions',
    'example.com',
    'key1',
    '--update',
    '--subdomain', '_acme_challenge',
    '-s', 'staging',
  ]);
  assert.equal(parsedTsig.command, 'tsig');
  assert.equal(parsedTsig.action, 'set-permissions');
  assert.deepEqual(parsedTsig.positionals, ['example.com', 'key1']);
  assert.equal(parsedTsig.options.update, true);
  assert.deepEqual(parsedTsig.options.subdomain, ['_acme_challenge', 'staging']);
});

test('CLI shows version on --version or -V', async () => {
  const cap = createCapture();
  const code = await runCli(['--version'], cap);
  assert.equal(code, 0);
  assert.match(cap.getStdout(), /@onlydns\/cli 1\.3\.0/);

  const cap2 = createCapture();
  const code2 = await runCli(['-V'], cap2);
  assert.equal(code2, 0);
  assert.match(cap2.getStdout(), /@onlydns\/cli 1\.3\.0/);
});

test('CLI shows help on --help or missing command', async () => {
  const cap = createCapture();
  const code = await runCli(['--help'], cap);
  assert.equal(code, 0);
  assert.match(cap.getStdout(), /usage: onlydns/);
  assert.match(cap.getStdout(), /domains/);
  assert.match(cap.getStdout(), /records/);
  assert.match(cap.getStdout(), /dnssec/);
  assert.match(cap.getStdout(), /tsig/);
  assert.match(cap.getStdout(), /config/);

  const capEmpty = createCapture();
  const codeEmpty = await runCli([], capEmpty);
  assert.equal(codeEmpty, 0);
  assert.match(capEmpty.getStdout(), /usage: onlydns/);
});

test('CLI shows subcommand specific help', async () => {
  const capDomains = createCapture();
  await runCli(['domains', '--help'], capDomains);
  assert.match(capDomains.getStdout(), /Domain management commands/);

  const capRecords = createCapture();
  await runCli(['records', '--help'], capRecords);
  assert.match(capRecords.getStdout(), /DNS record management commands/);

  const capDnssec = createCapture();
  await runCli(['dnssec', '--help'], capDnssec);
  assert.match(capDnssec.getStdout(), /DNSSEC lifecycle management commands/);

  const capTsig = createCapture();
  await runCli(['tsig', '--help'], capTsig);
  assert.match(capTsig.getStdout(), /TSIG key management commands/);

  const capConfig = createCapture();
  await runCli(['config', '--help'], capConfig);
  assert.match(capConfig.getStdout(), /Configuration and credential management commands/);
});

test('CLI config management: set-key, get-key, path, and clear', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'onlydns-test-config-'));
  const originalXdg = process.env.XDG_CONFIG_HOME;
  const originalToken = process.env.ONLYDNS_API_TOKEN;

  try {
    process.env.XDG_CONFIG_HOME = tempDir;
    delete process.env.ONLYDNS_API_TOKEN;

    // 1. Path command
    const capPath = createCapture();
    const codePath = await runCli(['config', 'path'], capPath);
    assert.equal(codePath, 0);
    assert.match(capPath.getStdout(), /config\.json/);

    // 2. Set key
    const capSet = createCapture();
    const codeSet = await runCli(['config', 'set-key', 'secret_token_12345'], capSet);
    assert.equal(codeSet, 0);
    assert.match(capSet.getStdout(), /API key successfully saved/);

    // Check stored value
    assert.equal(getStoredApiToken(), 'secret_token_12345');
    assert.equal(getApiKey(), 'secret_token_12345');

    // 3. Get key (masked)
    const capGet = createCapture();
    const codeGet = await runCli(['config', 'get-key'], capGet);
    assert.equal(codeGet, 0);
    assert.match(capGet.getStdout(), /Active API key: secr\*+2345/);

    // 4. Get key with --json
    const capGetJson = createCapture();
    const codeGetJson = await runCli(['config', 'get-key', '--json'], capGetJson);
    assert.equal(codeGetJson, 0);
    const parsedJson = JSON.parse(capGetJson.getStdout());
    assert.equal(parsedJson.stored_key_present, true);
    assert.equal(parsedJson.active_key_present, true);

    // 5. Clear key
    const capClear = createCapture();
    const codeClear = await runCli(['config', 'clear'], capClear);
    assert.equal(codeClear, 0);
    assert.match(capClear.getStdout(), /Configuration file cleared/);
    assert.equal(getStoredApiToken(), undefined);

    // 6. Missing key error
    const capMissing = createCapture();
    const codeMissing = await runCli(['config', 'set-key'], capMissing);
    assert.equal(codeMissing, 2);
    assert.match(capMissing.getStderr(), /API key is required/);
  } finally {
    if (originalXdg !== undefined) process.env.XDG_CONFIG_HOME = originalXdg;
    else delete process.env.XDG_CONFIG_HOME;
    if (originalToken !== undefined) process.env.ONLYDNS_API_TOKEN = originalToken;
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('CLI domains commands with mocked responses', async () => {
  const originalFetch = globalThis.fetch;
  try {
    // 1. List domains
    globalThis.fetch = async (url) => {
      if (url.includes('/dns?')) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(['example.com', 'test.net']),
          json: async () => ['example.com', 'test.net'],
        };
      }
      return { status: 404, ok: false, text: async () => JSON.stringify({ title: 'Not Found' }), json: async () => ({ title: 'Not Found' }) };
    };

    const capList = createCapture();
    const codeList = await runCli(['--api-key', 'mock_token', 'domains', 'list'], capList);
    assert.equal(codeList, 0);
    assert.match(capList.getStdout(), /Domains \(2\):/);
    assert.match(capList.getStdout(), /example\.com/);
    assert.match(capList.getStdout(), /test\.net/);

    // 2. List domains JSON
    const capListJson = createCapture();
    const codeListJson = await runCli(['--api-key', 'mock_token', 'domains', 'list', '--json'], capListJson);
    assert.equal(codeListJson, 0);
    const parsedList = JSON.parse(capListJson.getStdout());
    assert.deepEqual(parsedList, ['example.com', 'test.net']);

    // 3. Create domain
    let createdDomainPayload = null;
    globalThis.fetch = async (url, opts) => {
      if (opts.method === 'POST' && url.endsWith('/dns')) {
        createdDomainPayload = JSON.parse(opts.body);
        return { status: 200, ok: true, text: async () => JSON.stringify({}), json: async () => ({}) };
      }
      return { status: 400, ok: false, text: async () => JSON.stringify({ title: 'Error' }), json: async () => ({ title: 'Error' }) };
    };

    const capCreate = createCapture();
    const codeCreate = await runCli(['--api-key', 'mock_token', 'domains', 'create', 'newdomain.org'], capCreate);
    assert.equal(codeCreate, 0);
    assert.deepEqual(createdDomainPayload, { domain: 'newdomain.org' });
    assert.match(capCreate.getStdout(), /Successfully created domain 'newdomain\.org'/);

    // 4. Missing domain parameter
    const capErr = createCapture();
    const codeErr = await runCli(['--api-key', 'mock_token', 'domains', 'create'], capErr);
    assert.equal(codeErr, 2);
    assert.match(capErr.getStderr(), /Domain name is required/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI records commands: list, find with substring matching, add, update, remove', async () => {
  const originalFetch = globalThis.fetch;
  const mockRecords = [
    { name: 'api.example.com.', type: 'A', ttl: 300, records: ['192.0.2.1'] },
    { name: 'mail.example.com.', type: 'A', ttl: 300, records: ['192.0.2.25'] },
    { name: 'www.example.com.', type: 'CNAME', ttl: 600, records: ['example.com.'] },
    { name: 'example.com.', type: 'TXT', ttl: 300, records: ['v=spf1 include:_spf.example.com ~all'] },
  ];

  try {
    globalThis.fetch = async (url, opts) => {
      if ((opts?.method || 'GET') === 'GET' && url.includes('/dns/example.com/records')) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(mockRecords),
          json: async () => mockRecords,
        };
      }
      if (opts?.method === 'PATCH' && url.includes('/dns/example.com/records')) {
        return {
          status: 200,
          ok: true,
          text: async () => opts.body,
          json: async () => JSON.parse(opts.body),
        };
      }
      return { status: 404, ok: false, text: async () => JSON.stringify({ title: 'Not Found' }), json: async () => ({ title: 'Not Found' }) };
    };

    // 1. Records list
    const capList = createCapture();
    const codeList = await runCli(['--api-key', 'mock_token', 'records', 'list', 'example.com'], capList);
    assert.equal(codeList, 0);
    assert.match(capList.getStdout(), /NAME\s+TYPE\s+TTL\s+VALUES/);
    assert.match(capList.getStdout(), /api\.example\.com\.\s+A\s+300\s+192\.0\.2\.1/);

    // 2. Records find by name substring
    const capFindName = createCapture();
    const codeFindName = await runCli(['--api-key', 'mock_token', 'records', 'find', 'example.com', '--name', 'api'], capFindName);
    assert.equal(codeFindName, 0);
    assert.match(capFindName.getStdout(), /api\.example\.com\./);
    assert.doesNotMatch(capFindName.getStdout(), /mail\.example\.com\./);

    // 3. Records find by type
    const capFindType = createCapture();
    const codeFindType = await runCli(['--api-key', 'mock_token', 'records', 'find', 'example.com', '--type', 'TXT'], capFindType);
    assert.equal(codeFindType, 0);
    assert.match(capFindType.getStdout(), /v=spf1/);

    // 4. Records find by value substring
    const capFindVal = createCapture();
    const codeFindVal = await runCli(['--api-key', 'mock_token', 'records', 'find', 'example.com', '--value', '192.0.2.25'], capFindVal);
    assert.equal(codeFindVal, 0);
    assert.match(capFindVal.getStdout(), /mail\.example\.com\./);

    // 5. Records find without any filters -> Error code 2
    const capFindNoFilter = createCapture();
    const codeFindNoFilter = await runCli(['--api-key', 'mock_token', 'records', 'find', 'example.com'], capFindNoFilter);
    assert.equal(codeFindNoFilter, 2);
    assert.match(capFindNoFilter.getStderr(), /At least one filter option \(--name, --type, or --value\) is required/);

    // 6. Records add
    const capAdd = createCapture();
    const codeAdd = await runCli([
      '--api-key', 'mock_token',
      'records', 'add', 'example.com',
      '--name', 'blog',
      '--type', 'A',
      '--value', '192.0.2.50',
      '--ttl', '300',
    ], capAdd);
    assert.equal(codeAdd, 0);
    assert.match(capAdd.getStdout(), /Added record blog A -> 192\.0\.2\.50 \(TTL 300\)/);

    // 7. Records update
    const capUpdate = createCapture();
    const codeUpdate = await runCli([
      '--api-key', 'mock_token',
      'records', 'update', 'example.com',
      '-n', 'api',
      '-t', 'A',
      '-v', '192.0.2.100',
    ], capUpdate);
    assert.equal(codeUpdate, 0);
    assert.match(capUpdate.getStdout(), /Updated record api A -> 192\.0\.2\.100/);

    // 8. Records remove
    const capRemove = createCapture();
    const codeRemove = await runCli([
      '--api-key', 'mock_token',
      'records', 'remove', 'example.com',
      '-n', 'api',
      '-t', 'A',
    ], capRemove);
    assert.equal(codeRemove, 0);
    assert.match(capRemove.getStdout(), /Removed record api A from 'example\.com'/);

    // 9. Records missing action / domain
    const capMissingAction = createCapture();
    const codeMissingAction = await runCli(['--api-key', 'mock_token', 'records'], capMissingAction);
    assert.equal(codeMissingAction, 2);
    assert.match(capMissingAction.getStderr(), /Please specify a records action/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI DNSSEC commands: status, enable, disable', async () => {
  const originalFetch = globalThis.fetch;
  const mockStatus = {
    enabled: true,
    nsec3param: '1 0 10 abcd',
    keys: [
      {
        keyTag: 2371,
        algorithm: 13,
        digestType: 2,
        digest: '4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B1C2D3E4F5A6B7C8D9E0F1A2B3C4D5E',
      },
    ],
  };

  try {
    globalThis.fetch = async (url, opts) => {
      const method = opts?.method || 'GET';
      if (method === 'GET' && url.includes('/dnssec')) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(mockStatus),
          json: async () => mockStatus,
        };
      }
      if (method === 'POST' && url.includes('/dnssec')) {
        return { status: 200, ok: true, text: async () => JSON.stringify({}), json: async () => ({}) };
      }
      if (method === 'DELETE' && url.includes('/dnssec')) {
        return { status: 204, ok: true, text: async () => '' };
      }
      return { status: 400, ok: false, text: async () => JSON.stringify({ title: 'Error' }), json: async () => ({ title: 'Error' }) };
    };

    // 1. DNSSEC Status
    const capStatus = createCapture();
    const codeStatus = await runCli(['--api-key', 'mock_token', 'dnssec', 'status', 'example.com'], capStatus);
    assert.equal(codeStatus, 0);
    assert.match(capStatus.getStdout(), /DNSSEC Status for example\.com:/);
    assert.match(capStatus.getStdout(), /Enabled:\s+true/);
    assert.match(capStatus.getStdout(), /KeyTag: 2371/);

    // 2. DNSSEC Status JSON
    const capStatusJson = createCapture();
    const codeStatusJson = await runCli(['--api-key', 'mock_token', 'dnssec', 'status', 'example.com', '--json'], capStatusJson);
    assert.equal(codeStatusJson, 0);
    const parsed = JSON.parse(capStatusJson.getStdout());
    assert.equal(parsed.enabled, true);
    assert.equal(parsed.keys[0].keyTag, 2371);

    // 3. DNSSEC Enable
    const capEnable = createCapture();
    const codeEnable = await runCli(['--api-key', 'mock_token', 'dnssec', 'enable', 'example.com'], capEnable);
    assert.equal(codeEnable, 0);
    assert.match(capEnable.getStdout(), /DNSSEC successfully enabled for 'example\.com'/);

    // 4. DNSSEC Disable
    const capDisable = createCapture();
    const codeDisable = await runCli(['--api-key', 'mock_token', 'dnssec', 'disable', 'example.com'], capDisable);
    assert.equal(codeDisable, 0);
    assert.match(capDisable.getStdout(), /DNSSEC successfully disabled for 'example\.com'/);

    // 5. DNSSEC missing action
    const capErr = createCapture();
    const codeErr = await runCli(['--api-key', 'mock_token', 'dnssec'], capErr);
    assert.equal(codeErr, 2);
    assert.match(capErr.getStderr(), /Please specify a dnssec action/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI TSIG commands: list, create, get, get-domain, set-permissions, clear', async () => {
  const originalFetch = globalThis.fetch;
  const mockKeys = [
    { name: 'primary-key', algorithm: 'hmac-sha256', key: 'secret1==' },
    { name: 'secondary-key', algorithm: 'hmac-sha512', key: 'secret2==' },
  ];
  let lastPatchBody = null;

  try {
    globalThis.fetch = async (url, opts) => {
      const method = opts?.method || 'GET';
      if (method === 'GET' && url.endsWith('/dns/tsig')) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ tsigKeys: mockKeys }),
          json: async () => ({ tsigKeys: mockKeys }),
        };
      }
      if (method === 'POST' && url.endsWith('/dns/tsig')) {
        const res = {
          name: 'generated-key-123',
          algorithm: 'hmac-sha256',
          key: 'generated_secret==',
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(res),
          json: async () => res,
        };
      }
      if (method === 'GET' && url.includes('/dns/tsig/primary-key')) {
        const res = {
          name: 'primary-key',
          algorithm: 'hmac-sha256',
          key: 'secret1==',
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(res),
          json: async () => res,
        };
      }
      if (method === 'GET' && url.endsWith('/dns/example.com/tsig')) {
        const res = {
          'primary-key': {
            allowAxfr: true,
            allowDnsUpdate: true,
            subdomains: ['_acme-challenge', 'staging'],
          },
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(res),
          json: async () => res,
        };
      }
      if (method === 'PATCH' && url.includes('/tsig/')) {
        lastPatchBody = JSON.parse(opts.body);
        return { status: 200, ok: true, text: async () => JSON.stringify({}), json: async () => ({}) };
      }
      if (method === 'DELETE' && url.endsWith('/tsig')) {
        return { status: 204, ok: true, text: async () => '' };
      }
      return { status: 400, ok: false, text: async () => JSON.stringify({ title: 'Error' }), json: async () => ({ title: 'Error' }) };
    };

    // 1. TSIG List
    const capList = createCapture();
    const codeList = await runCli(['--api-key', 'mock_token', 'tsig', 'list'], capList);
    assert.equal(codeList, 0);
    assert.match(capList.getStdout(), /TSIG Keys \(2\):/);
    assert.match(capList.getStdout(), /primary-key/);

    // 2. TSIG Create
    const capCreate = createCapture();
    const codeCreate = await runCli(['--api-key', 'mock_token', 'tsig', 'create', '--algo', 'hmac-sha256'], capCreate);
    assert.equal(codeCreate, 0);
    assert.match(capCreate.getStdout(), /Created TSIG key 'generated-key-123'/);

    // 3. TSIG Get
    const capGet = createCapture();
    const codeGet = await runCli(['--api-key', 'mock_token', 'tsig', 'get', 'primary-key'], capGet);
    assert.equal(codeGet, 0);
    assert.match(capGet.getStdout(), /TSIG Key 'primary-key':/);
    assert.match(capGet.getStdout(), /Secret:\s+secret1==/);

    // 4. TSIG Get Domain Permissions
    const capGetDomain = createCapture();
    const codeGetDomain = await runCli(['--api-key', 'mock_token', 'tsig', 'get-domain', 'example.com'], capGetDomain);
    assert.equal(codeGetDomain, 0);
    assert.match(capGetDomain.getStdout(), /TSIG Key Permissions for domain 'example\.com':/);
    assert.match(capGetDomain.getStdout(), /primary-key\s+AXFR=true, DynamicUpdate=true \(Subdomains: _acme-challenge, staging\)/);

    // 5. TSIG Get Domain Permissions JSON
    const capGetDomainJson = createCapture();
    const codeGetDomainJson = await runCli(['--api-key', 'mock_token', 'tsig', 'domain', 'example.com', '--json'], capGetDomainJson);
    assert.equal(codeGetDomainJson, 0);
    const parsedDomainPerms = JSON.parse(capGetDomainJson.getStdout());
    assert.equal(parsedDomainPerms['primary-key'].allowAxfr, true);
    assert.deepEqual(parsedDomainPerms['primary-key'].subdomains, ['_acme-challenge', 'staging']);

    // 6. TSIG Set Permissions without subdomains
    const capPerm = createCapture();
    const codePerm = await runCli([
      '--api-key', 'mock_token',
      'tsig', 'set-permissions', 'example.com', 'primary-key',
      '--transfer', '--update',
    ], capPerm);
    assert.equal(codePerm, 0);
    assert.match(capPerm.getStdout(), /Updated TSIG permissions for domain 'example\.com' key 'primary-key': AXFR=true, DynamicUpdate=true/);
    assert.equal(lastPatchBody.allowAxfr, true);
    assert.equal(lastPatchBody.allowDnsUpdate, true);
    assert.equal(lastPatchBody.subdomains, undefined);

    // 7. TSIG Set Permissions with --subdomain
    const capPermSub = createCapture();
    const codePermSub = await runCli([
      '--api-key', 'mock_token',
      'tsig', 'set-permissions', 'example.com', 'primary-key',
      '--update',
      '--subdomain', '_acme_challenge',
      '-s', 'staging',
    ], capPermSub);
    assert.equal(codePermSub, 0);
    assert.match(capPermSub.getStdout(), /Subdomains=\[_acme_challenge, staging\]/);
    assert.deepEqual(lastPatchBody.subdomains, ['_acme_challenge', 'staging']);

    // 8. TSIG Set Permissions with comma-separated --subdomains and JSON output
    const capPermSubJson = createCapture();
    const codePermSubJson = await runCli([
      '--api-key', 'mock_token',
      'tsig', 'set-permissions', 'example.com', 'primary-key',
      '--subdomains', '_acme_challenge,staging',
      '--json',
    ], capPermSubJson);
    assert.equal(codePermSubJson, 0);
    const parsedSubJson = JSON.parse(capPermSubJson.getStdout());
    assert.equal(parsedSubJson.status, 'ok');
    assert.deepEqual(parsedSubJson.subdomains, ['_acme_challenge', 'staging']);

    // 9. TSIG Clear
    const capClear = createCapture();
    const codeClear = await runCli(['--api-key', 'mock_token', 'tsig', 'clear', 'example.com'], capClear);
    assert.equal(codeClear, 0);
    assert.match(capClear.getStdout(), /Cleared all TSIG keys for domain 'example\.com'/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI handles AuthenticationError and API errors gracefully', async () => {
  const originalFetch = globalThis.fetch;
  const originalToken = process.env.ONLYDNS_API_TOKEN;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'onlydns-err-test-'));

  try {
    process.env.XDG_CONFIG_HOME = tempDir;
    delete process.env.ONLYDNS_API_TOKEN;

    // 1. Missing authentication token
    const capAuth = createCapture();
    const codeAuth = await runCli(['domains', 'list'], capAuth);
    assert.equal(codeAuth, 1);
    assert.match(capAuth.getStderr(), /Authentication Error/);

    // 2. 404 Not Found error from API
    globalThis.fetch = async () => ({
      status: 404,
      ok: false,
      text: async () => JSON.stringify({ title: 'Domain not found', description: ['The specified domain does not exist'] }),
      json: async () => ({ title: 'Domain not found', description: ['The specified domain does not exist'] }),
    });

    const cap404 = createCapture();
    const code404 = await runCli(['--api-key', 'test_key', 'records', 'list', 'nonexistent.com'], cap404);
    assert.equal(code404, 1);
    assert.match(cap404.getStderr(), /Not Found:.*Domain not found/);

    // 3. 400 Validation error from API
    globalThis.fetch = async () => ({
      status: 400,
      ok: false,
      text: async () => JSON.stringify({ title: 'Invalid Record', description: ['TTL must be greater than 0'] }),
      json: async () => ({ title: 'Invalid Record', description: ['TTL must be greater than 0'] }),
    });

    const cap400 = createCapture();
    const code400 = await runCli([
      '--api-key', 'test_key',
      'records', 'add', 'example.com',
      '-n', 'bad', '-t', 'A', '-v', '192.0.2.1',
    ], cap400);
    assert.equal(code400, 1);
    assert.match(cap400.getStderr(), /Validation Error:.*Invalid Record/);

    // 4. Unknown subcommand error
    const capUnknown = createCapture();
    const codeUnknown = await runCli(['foobar'], capUnknown);
    assert.equal(codeUnknown, 2);
    assert.match(capUnknown.getStderr(), /Unknown command 'foobar'/);
  } finally {
    globalThis.fetch = originalFetch;
    if (originalToken !== undefined) process.env.ONLYDNS_API_TOKEN = originalToken;
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('CLI users command handles user get with optional phone and invite', async () => {
  const originalFetch = globalThis.fetch;
  let lastRequestBody = null;

  try {
    globalThis.fetch = async (url, init) => {
      const urlStr = String(url);
      if (init && init.body) {
        lastRequestBody = JSON.parse(init.body);
      }

      if (urlStr.endsWith('/users/user_with_phone')) {
        const data = {
          userId: 'user_with_phone',
          accountId: 'acc_123',
          userName: 'phoneuser@example.com',
          firstName: 'Phone',
          lastName: 'User',
          phone: '+15551234567',
          scopes: ['read', 'records:write'],
          allowedZones: ['example.com'],
          locked: false,
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      if (urlStr.endsWith('/users/user_without_phone')) {
        const data = {
          userId: 'user_without_phone',
          accountId: 'acc_123',
          userName: 'nophone@example.com',
          firstName: 'No',
          lastName: 'Phone',
          phone: null,
          scopes: ['admin'],
          allowedZones: null,
          locked: false,
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      if (urlStr.endsWith('/users') && init?.method === 'POST') {
        const data = {
          userId: 'new_user_id',
          accountId: 'acc_123',
          userName: lastRequestBody.email,
          phone: lastRequestBody.phone || null,
          scopes: lastRequestBody.scopes || ['admin'],
        };
        return {
          status: 201,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      return {
        status: 404,
        ok: false,
        text: async () => JSON.stringify({ title: 'Not Found', description: ['Resource not found'] }),
        json: async () => ({ title: 'Not Found', description: ['Resource not found'] }),
      };
    };

    // 1. User with phone
    const cap1 = createCapture();
    const code1 = await runCli(['--api-key', 'mock_key', 'users', 'get', 'user_with_phone'], cap1);
    assert.equal(code1, 0);
    assert.match(cap1.getStdout(), /Phone:\s+\+15551234567/);

    // 2. User without phone ("Not provided")
    const cap2 = createCapture();
    const code2 = await runCli(['--api-key', 'mock_key', 'users', 'get', 'user_without_phone'], cap2);
    assert.equal(code2, 0);
    assert.match(cap2.getStdout(), /Phone:\s+Not provided/);

    // 3. User invite with phone option
    const cap3 = createCapture();
    const code3 = await runCli(['--api-key', 'mock_key', 'users', 'invite', 'new@example.com', '--phone', '+15559876543'], cap3);
    assert.equal(code3, 0);
    assert.equal(lastRequestBody.phone, '+15559876543');
    assert.match(cap3.getStdout(), /User 'new@example\.com' successfully invited/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI account commands: get account details, oidc get, oidc set, oidc test, oidc delete', async () => {
  const originalFetch = globalThis.fetch;
  let lastBody = null;
  let lastMethod = null;

  try {
    globalThis.fetch = async (url, init) => {
      const urlStr = String(url);
      lastMethod = init?.method || 'GET';
      if (init && init.body) {
        lastBody = JSON.parse(init.body);
      }

      if (urlStr.endsWith('/account') && lastMethod === 'GET') {
        const data = {
          accountId: '018f1234-5678-7000-8000-000000000001',
          activeAt: '2024-01-01T00:00:00+00:00',
          companyName: 'Acme Corporation',
          firstName: 'Jane',
          lastName: 'Doe',
          address: {
            street1: '123 Innovation Way',
            city: 'Austin',
            state: 'TX',
            countryId: 'US',
            postalCode: '78701',
          },
          package: {
            id: '018f1234-5678-7000-8000-000000000002',
            description: 'Enterprise Tier',
            amount: 49.99,
            features: {
              domains: 50,
              records: 5000,
              queries: 1000000,
              dnssec: true,
              tsig: true,
              proxy: true,
              customSSO: true,
            },
          },
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      if (urlStr.endsWith('/account/oidc') && lastMethod === 'GET') {
        const data = {
          configured: true,
          accountId: '018f1234-5678-7000-8000-000000000001',
          discoveryUrl: 'https://idp.example.com/.well-known/openid-configuration',
          clientId: 'client-123',
          clientSecretMasked: 'secr*****',
          enforceSso: false,
          breakGlassAdminsCount: 1,
          canEnforceSso: true,
          nonCompliantUsers: [],
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      if (urlStr.endsWith('/account/oidc') && lastMethod === 'POST') {
        const data = {
          configured: true,
          discoveryUrl: lastBody.discoveryUrl,
          clientId: lastBody.clientId,
          enforceSso: Boolean(lastBody.enforceSso),
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      if (urlStr.endsWith('/account/oidc') && lastMethod === 'DELETE') {
        const data = {
          success: true,
          message: 'OIDC configuration removed successfully',
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      if (urlStr.endsWith('/account/oidc/test') && lastMethod === 'POST') {
        const data = {
          success: true,
          issuer: 'https://idp.example.com',
          authorizationEndpoint: 'https://idp.example.com/oauth2/v1/authorize',
          tokenEndpoint: 'https://idp.example.com/oauth2/v1/token',
        };
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify(data),
          json: async () => data,
        };
      }

      return {
        status: 404,
        ok: false,
        text: async () => JSON.stringify({ title: 'Not Found' }),
        json: async () => ({ title: 'Not Found' }),
      };
    };

    // 1. account get
    const cap1 = createCapture();
    const code1 = await runCli(['--api-key', 'mock_key', 'account'], cap1);
    assert.equal(code1, 0);
    assert.match(cap1.getStdout(), /018f1234-5678-7000-8000-000000000001/);
    assert.match(cap1.getStdout(), /CustomSSO=true/);

    // 2. account oidc get
    const cap2 = createCapture();
    const code2 = await runCli(['--api-key', 'mock_key', 'account', 'oidc', 'get'], cap2);
    assert.equal(code2, 0);
    assert.match(cap2.getStdout(), /Configured:\s+true/);
    assert.match(cap2.getStdout(), /client-123/);

    // 3. account oidc set
    const cap3 = createCapture();
    const code3 = await runCli([
      '--api-key', 'mock_key',
      'account', 'oidc', 'set',
      '--discovery-url', 'https://idp.example.com/.well-known/openid-configuration',
      '--client-id', 'client-123',
      '--client-secret', 'secret123',
      '--enforce-sso',
    ], cap3);
    assert.equal(code3, 0);
    assert.equal(lastBody.discoveryUrl, 'https://idp.example.com/.well-known/openid-configuration');
    assert.equal(lastBody.clientId, 'client-123');
    assert.equal(lastBody.enforceSso, true);
    assert.match(cap3.getStdout(), /Custom OIDC SSO configuration saved successfully/);

    // 4. account oidc test
    const cap4 = createCapture();
    const code4 = await runCli(['--api-key', 'mock_key', 'account', 'oidc', 'test', '--discovery-url', 'https://idp.example.com'], cap4);
    assert.equal(code4, 0);
    assert.match(cap4.getStdout(), /OIDC SSO discovery endpoint test successful/);
    assert.match(cap4.getStdout(), /https:\/\/idp\.example\.com/);

    // 5. account oidc delete
    const cap5 = createCapture();
    const code5 = await runCli(['--api-key', 'mock_key', 'account', 'oidc', 'delete'], cap5);
    assert.equal(code5, 0);
    assert.match(cap5.getStdout(), /Custom OIDC SSO configuration removed successfully/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI history commands list, show and diff with mocked responses', async () => {
  const originalFetch = globalThis.fetch;
  const requests = [];
  const json = (body, status = 200) => ({
    status,
    ok: status < 400,
    statusText: 'x',
    text: async () => JSON.stringify(body),
    json: async () => body,
  });
  try {
    globalThis.fetch = async (url, opts) => {
      requests.push(`${opts.method} ${url}`);
      if (url.includes('/history/h1/records')) {
        return json([
          { name: 'www.example.com.', type: 'A', ttl: 300, records: ['192.0.2.1'] },
          { name: 'old.example.com.', type: 'A', ttl: 300, records: ['192.0.2.9'] },
        ]);
      }
      if (url.includes('/history/h2/records')) {
        return json([{ name: 'www.example.com.', type: 'A', ttl: 300, records: ['192.0.2.1'] }]);
      }
      if (url.includes('/history')) {
        return json([
          { historyId: 'h2', serial: 2026121002, createdAt: '2026-12-10T09:00:00.000Z' },
          { historyId: 'h1', serial: 2026121001, createdAt: '2026-12-10T08:00:00.000Z' },
        ]);
      }
      if (url.endsWith('/records')) {
        return json([{ name: 'www.example.com.', type: 'A', ttl: 300, records: ['192.0.2.2'] }]);
      }
      return json({ title: 'Not Found' }, 404);
    };

    const capList = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'list', 'example.com', '--limit', '5', '--offset', '2'], capList), 0);
    assert.match(requests.at(-1), /\/dns\/example\.com\/history\?offset=2&limit=5$/);
    assert.match(capList.getStdout(), /2026121002\s+h2/);

    const capListJson = createCapture();
    assert.equal(await runCli(['-k', 't', '--json', 'history', 'list', 'example.com'], capListJson), 0);
    assert.equal(JSON.parse(capListJson.getStdout())[1].historyId, 'h1');

    const capShow = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'show', 'example.com', 'h1'], capShow), 0);
    assert.match(capShow.getStdout(), /old\.example\.com\./);

    const capDiff = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'diff', 'example.com', 'h1'], capDiff), 0);
    const diffText = capDiff.getStdout();
    assert.match(diffText, /Changes made to 'example\.com' since version h1:/);
    assert.match(diffText, /Deleted since this version \(restoring adds them back\):\n {2}- old\.example\.com\. A 300 192\.0\.2\.9/);
    assert.match(diffText, /Changed since this version \(restoring changes them back\):\n {2}~ www\.example\.com\. A\n {6}now: +300 192\.0\.2\.2\n {6}this version: 300 192\.0\.2\.1/);
    assert.doesNotMatch(diffText, /Added since/);
    assert.match(diffText, /\(0 added, 1 deleted, 1 changed since this version\)/);

    const capDiffJson = createCapture();
    assert.equal(await runCli(['-k', 't', '--json', 'history', 'diff', 'example.com', 'h1'], capDiffJson), 0);
    const diffJson = JSON.parse(capDiffJson.getStdout());
    assert.equal(diffJson.from, 'h1');
    assert.equal(diffJson.to, 'current records');
    assert.deepEqual(diffJson.deleted.map((r) => r.name), ['old.example.com.']);
    assert.deepEqual(diffJson.changed[0].from.records, ['192.0.2.1']);
    assert.deepEqual(diffJson.changed[0].to.records, ['192.0.2.2']);
    assert.match(diffJson.restoring, /deletes the record sets added since/);

    const capAgainst = createCapture();
    assert.equal(await runCli(['-k', 't', '--json', 'history', 'diff', 'example.com', 'h1', '--against', 'h2'], capAgainst), 0);
    const diff = JSON.parse(capAgainst.getStdout());
    assert.equal(diff.to, 'h2');
    assert.deepEqual(diff.deleted.map((r) => r.name), ['old.example.com.']);
    assert.equal(diff.added.length, 0);
    assert.equal(diff.changed.length, 0);
    assert.equal(diff.restoring, undefined);

    const capAgainstText = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'diff', 'example.com', 'h1', '--against', 'h2'], capAgainstText), 0);
    assert.match(capAgainstText.getStdout(), /Deleted between this version and version h2:\n {2}- old\.example\.com\./);
    assert.doesNotMatch(capAgainstText.getStdout(), /restoring/);

    const capMissing = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'show', 'example.com'], capMissing), 2);
    assert.match(capMissing.getStderr(), /History ID is required/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI history restore asks for confirmation and refuses without a terminal', async () => {
  const originalFetch = globalThis.fetch;
  let restoreCalls = 0;
  let restoreStatus = 204;
  try {
    globalThis.fetch = async (url, opts) => {
      if (opts.method === 'POST' && url.endsWith('/history/h1/restore')) {
        restoreCalls++;
        if (restoreStatus === 204) return { status: 204, ok: true, text: async () => '' };
        return { status: restoreStatus, ok: false, statusText: 'x', json: async () => ({ title: 'refused' }) };
      }
      if (url.includes('/history/h1/records')) {
        return { status: 200, ok: true, text: async () => JSON.stringify([{ name: 'www.example.com.', type: 'A', ttl: 300, records: ['192.0.2.1'] }]) };
      }
      if (url.includes('/history')) {
        return { status: 200, ok: true, text: async () => JSON.stringify([{ historyId: 'h1', serial: 2026121001, createdAt: '2026-12-10T08:00:00.000Z' }]) };
      }
      return { status: 200, ok: true, text: async () => JSON.stringify([{ name: 'www.example.com.', type: 'A', ttl: 300, records: ['192.0.2.2'] }]) };
    };

    // No terminal, no --yes: refuse.
    const capRefuse = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'restore', 'example.com', 'h1'], { ...capRefuse, interactive: false }), 1);
    assert.match(capRefuse.getStderr(), /--yes/);
    assert.equal(restoreCalls, 0);

    // Terminal, answer no.
    let question = '';
    const capNo = createCapture();
    const no = await runCli(['-k', 't', 'history', 'restore', 'example.com', 'h1'], {
      ...capNo,
      interactive: true,
      prompt: async (q) => { question = q; return 'n'; },
    });
    assert.equal(no, 1);
    assert.match(question, /Restore example\.com to serial 2026121001 saved at/);
    assert.match(capNo.getStdout(), /since this version, which restoring undoes/);
    assert.match(capNo.getStdout(), /~ www\.example\.com\. A\n {6}now: +300 192\.0\.2\.2\n {6}this version: 300 192\.0\.2\.1/);
    assert.equal(restoreCalls, 0);

    // Terminal, answer yes.
    const capYes = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'restore', 'example.com', 'h1'], { ...capYes, interactive: true, prompt: async () => 'y' }), 0);
    assert.equal(restoreCalls, 1);
    assert.match(capYes.getStdout(), /Restored 'example\.com'/);

    // --yes without a terminal.
    const capFlag = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'restore', 'example.com', 'h1', '--yes'], { ...capFlag, interactive: false }), 0);
    assert.equal(restoreCalls, 2);

    // 409 and 403 become plain sentences.
    restoreStatus = 409;
    const cap409 = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'restore', 'example.com', 'h1', '-y'], cap409), 1);
    assert.match(cap409.getStderr(), /no records/);
    restoreStatus = 403;
    const cap403 = createCapture();
    assert.equal(await runCli(['-k', 't', 'history', 'restore', 'example.com', 'h1', '-y'], cap403), 1);
    assert.match(cap403.getStderr(), /not included in your package/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('CLI records patch: file, standard input and invalid input', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'onlydns-test-patch-'));
  const file = path.join(dir, 'changes.json');
  const originalFetch = globalThis.fetch;
  const requests = [];
  try {
    globalThis.fetch = async (url, opts) => {
      requests.push({ url, method: opts.method, body: JSON.parse(opts.body) });
      return { status: 204, ok: true, text: async () => '' };
    };
    const changes = [
      { action: 'create', name: 'api', type: 'A', ttl: 300, records: ['192.0.2.1'] },
      { action: 'delete', name: 'old', type: 'CNAME' },
    ];
    const run = (fileArg, cap) => runCli(['-k', 'mock_token', 'records', 'patch', 'example.com', ...fileArg], cap);

    fs.writeFileSync(file, JSON.stringify(changes));
    const cap = createCapture();
    assert.equal(await run(['--file', file], cap), 0);
    assert.match(cap.getStdout(), /Applied 2 change\(s\) to 'example\.com'/);
    assert.equal(requests[0].method, 'PATCH');
    assert.match(requests[0].url, /\/dns\/example\.com\/records$/);
    assert.deepEqual(requests[0].body, [
      { action: 'create', name: 'api.example.com.', type: 'A', ttl: 300, records: ['192.0.2.1'] },
      { action: 'delete', name: 'old.example.com.', type: 'CNAME' },
    ]);

    assert.equal(await run(['-f', '-'], { ...createCapture(), readStdin: async () => JSON.stringify(changes) }), 0);
    assert.deepEqual(requests[1].body, requests[0].body);

    // Refused without a request
    assert.equal(await run([], createCapture()), 2);
    assert.equal(await run(['--file', path.join(dir, 'missing.json')], createCapture()), 2);
    for (const content of ['nope', '[]', '{"action":"delete"}', '[{"action":"delete","type":"A"}]']) {
      fs.writeFileSync(file, content);
      assert.equal(await run(['--file', file], createCapture()), 2, content);
    }
    assert.equal(requests.length, 2);
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
