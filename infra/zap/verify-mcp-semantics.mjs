/**
 * Verifies MCP JSON-RPC protocol & domain authorization semantics inside the
 * isolated `secureflow-zap-test_zap-internal` network without exposing raw tokens.
 */
import fs from 'node:fs';

function requireEnv(name) {
  const val = process.env[name]?.trim();
  if (!val) throw new Error(`Missing required env var ${name}`);
  return val;
}

function assertCondition(condition, message) {
  if (!condition) throw new Error(`MCP semantic assertion failed: ${message}`);
}

function parseMcpEnvelope(rawText, contentType) {
  if ((contentType ?? '').includes('text/event-stream')) {
    const dataLines = rawText
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim())
      .filter((line) => line.length > 0);
    if (dataLines.length === 0) {
      throw new Error('SSE MCP response contained no JSON-RPC data payload');
    }
    return JSON.parse(dataLines[dataLines.length - 1]);
  }
  return JSON.parse(rawText);
}

async function callMcp(mcpUrl, body, accessToken) {
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (accessToken) {
    headers['Authorization'] = `Bearer ${accessToken}`;
  }
  const res = await fetch(mcpUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return {
    status: res.status,
    headers: res.headers,
    text,
    json: text.trim().startsWith('{') || (res.headers.get('content-type') ?? '').includes('text/event-stream')
      ? parseMcpEnvelope(text, res.headers.get('content-type'))
      : null,
  };
}

async function main() {
  const authPath = requireEnv('AUTH_IN_PATH');
  const mcpUrl = requireEnv('MCP_RESOURCE_URL');
  const alphaFindingId = requireEnv('ALPHA_FINDING_ID');
  const betaFindingId = requireEnv('BETA_FINDING_ID');
  const outPath = requireEnv('SEMANTICS_OUT_PATH');

  const auth = JSON.parse(fs.readFileSync(authPath, 'utf8'));
  const token = auth.mcpAccessToken;
  assertCondition(typeof token === 'string' && token.length > 20, 'Valid synthetic MCP access token required');

  const results = [];
  const pause = () => new Promise((r) => setTimeout(r, 250));

  // 1. Unauthenticated POST /mcp -> 401 + RFC 9728 WWW-Authenticate
  const unauthRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'unauth', version: '1.0' } },
  });
  assertCondition(unauthRes.status === 401, `Expected 401 unauthenticated, got ${unauthRes.status}`);
  const wwwAuth = unauthRes.headers.get('www-authenticate') ?? '';
  assertCondition(wwwAuth.includes('resource_metadata='), 'Missing resource_metadata in WWW-Authenticate challenge');
  results.push({ check: 'unauthenticated_401_prm_challenge', status: unauthRes.status, passed: true });
  await pause();

  // 2. Authenticated initialize
  const initRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 2,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'semantic-verifier', version: '1.0' } },
  }, token);
  assertCondition(initRes.status === 200, `Expected 200 initialize, got ${initRes.status}`);
  assertCondition(initRes.json?.result?.serverInfo?.name === 'secureflow-mcp-server', 'Unexpected serverInfo.name');
  results.push({ check: 'authenticated_initialize', status: initRes.status, passed: true });
  await pause();

  // 3. tools/list -> exact 3 read-only tools
  const listToolsRes = await callMcp(mcpUrl, { jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }, token);
  assertCondition(listToolsRes.status === 200, `Expected 200 tools/list, got ${listToolsRes.status}`);
  const toolNames = (listToolsRes.json?.result?.tools ?? []).map((t) => t.name).sort();
  assertCondition(
    JSON.stringify(toolNames) === JSON.stringify(['get_finding_details', 'get_remediation_summary', 'list_my_findings']),
    `Unexpected MCP tools list: ${JSON.stringify(toolNames)}`,
  );
  results.push({ check: 'tools_list_exact_three_tools', status: listToolsRes.status, tools: toolNames, passed: true });
  await pause();

  // 4. list_my_findings -> includes alphaFindingId, excludes betaFindingId
  const listRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'list_my_findings', arguments: { page: 1, limit: 10 } },
  }, token);
  assertCondition(listRes.status === 200 && listRes.json?.result?.isError !== true, 'list_my_findings must succeed');
  const listSerialized = JSON.stringify(listRes.json?.result ?? {});
  assertCondition(listSerialized.includes(alphaFindingId), 'list_my_findings must contain authorized alpha finding');
  assertCondition(!listSerialized.includes(betaFindingId), 'list_my_findings leaked unauthorized beta finding ID');
  assertCondition(!listSerialized.includes('Confidential Cross-Project'), 'list_my_findings leaked unauthorized finding title');
  results.push({ check: 'list_my_findings_authorized_only', status: listRes.status, passed: true });
  await pause();

  // 5. get_finding_details on authorized finding
  const detailsRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: { name: 'get_finding_details', arguments: { findingId: alphaFindingId } },
  }, token);
  assertCondition(detailsRes.status === 200 && detailsRes.json?.result?.isError !== true, 'Authorized get_finding_details must succeed');
  const detailsStruct = detailsRes.json?.result?.structuredContent ?? {};
  assertCondition(detailsStruct?.finding?.id === alphaFindingId, 'Authorized get_finding_details returned wrong finding ID');
  assertCondition(typeof detailsStruct?.untrustedDataNotice === 'string', 'Missing untrustedDataNotice prompt-injection guard');
  results.push({ check: 'get_finding_details_authorized', status: detailsRes.status, passed: true });
  await pause();

  // 6. get_remediation_summary on authorized finding
  const remRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: { name: 'get_remediation_summary', arguments: { findingId: alphaFindingId } },
  }, token);
  assertCondition(remRes.status === 200 && remRes.json?.result?.isError !== true, 'Authorized get_remediation_summary must succeed');
  const remStruct = remRes.json?.result?.structuredContent ?? {};
  assertCondition(remStruct?.summary?.findingId === alphaFindingId, 'Remediation summary returned mismatched findingId');
  assertCondition(remStruct?.summary?.task?.taskStatus === 'IN_PROGRESS', 'Remediation summary missing active task status');
  results.push({ check: 'get_remediation_summary_authorized', status: remRes.status, passed: true });
  await pause();

  // 7. Cross-project BOLA get_finding_details on betaFindingId -> RESOURCE_NOT_FOUND error, zero disclosure
  const bolaRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: { name: 'get_finding_details', arguments: { findingId: betaFindingId } },
  }, token);
  assertCondition(bolaRes.status === 200 && bolaRes.json?.result?.isError === true, 'Cross-project get_finding_details must fail with tool error');
  const bolaText = JSON.stringify(bolaRes.json?.result ?? {});
  assertCondition(bolaText.includes('RESOURCE_NOT_FOUND'), 'Expected existence-hiding RESOURCE_NOT_FOUND error for cross-project lookup');
  assertCondition(!bolaText.includes('Confidential Cross-Project'), 'Cross-project error leaked protected finding title');
  results.push({ check: 'cross_project_bola_existence_hiding', status: bolaRes.status, passed: true });
  await pause();

  // 8. Unknown / write-like tool invocation -> rejected
  const unknownRes = await callMcp(mcpUrl, {
    jsonrpc: '2.0',
    id: 8,
    method: 'tools/call',
    params: { name: 'delete_finding', arguments: { findingId: alphaFindingId } },
  }, token);
  const rejected = unknownRes.json?.result?.isError === true || Boolean(unknownRes.json?.error);
  assertCondition(rejected, 'Unknown write-like tool call must be rejected');
  results.push({ check: 'unknown_tool_rejected', status: unknownRes.status, passed: true });

  const summary = {
    passed: true,
    checksPassed: results.length,
    checks: results,
  };
  fs.writeFileSync(outPath, JSON.stringify(summary, null, 2), 'utf8');
  console.log(JSON.stringify({ status: 'ok', checksPassed: results.length }));
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
