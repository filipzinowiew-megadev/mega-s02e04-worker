import { createCipheriv, randomBytes } from 'node:crypto';

const PROTOCOL_VERSION = '2025-11-25';
const SKILL_URI = 'skill://incident-lookup/SKILL.md';
const FIELDS = ['date', 'time', 'clock', 'line', 'cause'];
const audit = [];
let stage = 'startup';
let requestId = 0;
let sessionId;
let endpoint;
let negotiatedProtocolVersion = PROTOCOL_VERSION;

class SafeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SafeError';
  }
}

function maskJson(value, key = '') {
  if (/(step|receipt|ticket|token|session.?id|authorization|secret)/i.test(key)
    && (typeof value === 'string' || typeof value === 'number')) {
    return '[TOKEN REDACTED]';
  }
  if (Array.isArray(value)) return value.map((item) => maskJson(item));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskJson(v, k)]));
  }
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === 'object') return JSON.stringify(maskJson(parsed));
    } catch {
      // Ordinary text is retained verbatim in the encrypted audit payload.
    }
  }
  return value;
}

function ghMask(value) {
  const safe = String(value).replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
  process.stdout.write(`::add-mask::${safe}\n`);
}

function decodeSse(text, id) {
  const messages = [];
  for (const event of text.split(/\r?\n\r?\n/)) {
    const data = event.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trimStart()).join('\n');
    if (!data) continue;
    try {
      const parsed = JSON.parse(data);
      if (id === undefined || parsed.id === id || parsed.error) messages.push(parsed);
    } catch {
      // Ignore non-JSON SSE data events.
    }
  }
  return messages.find((message) => message.id === id) ?? messages.at(-1);
}

async function postRpc(method, params, { notification = false } = {}) {
  const id = notification ? undefined : ++requestId;
  const message = { jsonrpc: '2.0', ...(id === undefined ? {} : { id }), method, ...(params === undefined ? {} : { params }) };
  const headers = {
    Accept: 'application/json, text/event-stream',
    'Content-Type': 'application/json',
  };
  if (method !== 'initialize') headers['MCP-Protocol-Version'] = negotiatedProtocolVersion;
  if (sessionId) headers['MCP-Session-Id'] = sessionId;

  let response;
  let responseText = '';
  let parsed;
  let returnedSession;
  try {
    response = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(message),
      signal: AbortSignal.timeout(30_000),
    });
    responseText = await response.text();
    returnedSession = response.headers.get('mcp-session-id');
    if (returnedSession) sessionId = returnedSession;
    const contentType = response.headers.get('content-type') ?? '';
    if (responseText) {
      if (contentType.includes('text/event-stream')) parsed = decodeSse(responseText, id);
      else parsed = JSON.parse(responseText);
    }
  } catch {
    audit.push({
      request: { method: 'POST', url: '[CAPABILITY URL REDACTED]', headers: maskJson(headers), body: maskJson(message) },
      reply: { transportError: true },
    });
    throw new SafeError(`transport failed during ${method}`);
  }

  audit.push({
    request: { method: 'POST', url: '[CAPABILITY URL REDACTED]', headers: maskJson(headers), body: maskJson(message) },
    reply: {
      status: response.status,
      headers: maskJson({ 'content-type': response.headers.get('content-type'), 'mcp-session-id': returnedSession }),
      body: maskJson(parsed ?? responseText),
    },
  });

  if (!response.ok) throw new SafeError(`HTTP ${response.status} during ${method}`);
  if (notification) return undefined;
  if (!parsed) throw new SafeError(`empty MCP reply during ${method}`);
  if (parsed.error) throw new SafeError(`JSON-RPC error during ${method}`);
  return parsed.result;
}

function parseText(text) {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function toolPayload(result) {
  if (!result || result.isError) throw new SafeError('job tool returned an error');
  if (result.structuredContent !== undefined) return result.structuredContent;
  const textItems = (result.content ?? []).filter((item) => item?.type === 'text').map((item) => item.text);
  if (textItems.length === 1) return parseText(textItems[0]);
  if (textItems.length > 1) return textItems.map(parseText);
  return result;
}

function walk(value, callback, seen = new Set()) {
  if (typeof value === 'string') {
    const parsed = parseText(value);
    if (parsed !== value) walk(parsed, callback, seen);
    return;
  }
  if (!value || typeof value !== 'object' || seen.has(value)) return;
  seen.add(value);
  callback(value);
  if (Array.isArray(value)) {
    for (const item of value) walk(item, callback, seen);
  } else {
    for (const item of Object.values(value)) walk(item, callback, seen);
  }
}

function findString(value, keyPattern) {
  let found;
  walk(value, (object) => {
    if (found !== undefined || Array.isArray(object)) return;
    for (const [key, item] of Object.entries(object)) {
      if (keyPattern.test(key) && typeof item === 'string' && item.length > 0) {
        found = item;
        return;
      }
    }
  });
  return found;
}

function findStep(value) {
  const step = findString(value, /^(step|stepToken)$/i);
  if (!step) throw new SafeError('job tool did not return its next step token');
  ghMask(step);
  return step;
}

function getTool(definitions, name) {
  const found = definitions.find((tool) => tool.name === name);
  if (!found) throw new SafeError(`required job tool missing: ${name}`);
  return found;
}

function schemaOf(tool) {
  return tool.inputSchema ?? { type: 'object', properties: {} };
}

function ensureRequired(tool, args) {
  for (const key of schemaOf(tool).required ?? []) {
    if (!(key in args)) throw new SafeError(`required argument not mapped for ${tool.name}`);
  }
}

async function callTool(tool, args) {
  ensureRequired(tool, args);
  const result = await postRpc('tools/call', { name: tool.name, arguments: args });
  return toolPayload(result);
}

function collectObjects(value) {
  const objects = [];
  walk(value, (object) => {
    if (!Array.isArray(object)) objects.push(object);
  });
  return objects;
}

function hasTram3(value) {
  const strings = [];
  walk(value, (object) => {
    if (Array.isArray(object)) return;
    for (const [key, item] of Object.entries(object)) {
      if (typeof item === 'string' && /tram[\s_-]*3/i.test(item)) strings.push(`${key}: ${item}`);
    }
  });
  return strings.length > 0;
}

function idEntries(object) {
  return Object.entries(object).filter(([key, value]) =>
    /(^id$|id$|record|incident|entry|reference|^ref$|^key$)/i.test(key) && (typeof value === 'string' || typeof value === 'number'));
}

function chooseRecord(searchResult) {
  const candidates = collectObjects(searchResult).filter((object) => hasTram3(object) && idEntries(object).length > 0);
  candidates.sort((a, b) => JSON.stringify(a).length - JSON.stringify(b).length);
  if (!candidates.length) throw new SafeError('search result did not identify a tram-3 record');
  return candidates[0];
}

function findIdValue(record, parameterName) {
  if (record[parameterName] !== undefined) return record[parameterName];
  const entries = idEntries(record);
  const exact = entries.find(([key]) => key.toLowerCase() === parameterName.toLowerCase());
  const preferred = entries.find(([key]) => /^id$/i.test(key)) ?? entries[0];
  const value = (exact ?? preferred)?.[1];
  if (value === undefined) throw new SafeError('tram-3 search entry has no usable record identifier');
  return value;
}

function makeReadArgs(tool, record, step) {
  const schema = schemaOf(tool);
  const props = schema.properties ?? {};
  const args = {};
  if ('fields' in props) args.fields = FIELDS;
  if ('step' in props) args.step = step;
  const idParameter = Object.keys(props).find((key) => /(^id$|id$|record|incident|entry|reference|^ref$|^key$)/i.test(key));
  if (!idParameter) throw new SafeError('read schema has no record identifier argument');
  args[idParameter] = findIdValue(record, idParameter);
  return args;
}

function makeSearchArgs(tool) {
  const props = schemaOf(tool).properties ?? {};
  if (!('scope' in props)) throw new SafeError('search schema has no scope argument');
  const args = { scope: 'ops/live' };
  if ('query' in props) args.query = 'tram-3';
  return args;
}

function findFieldObject(value) {
  const candidates = collectObjects(value).filter((object) => FIELDS.every((field) => Object.hasOwn(object, field)));
  candidates.sort((a, b) => JSON.stringify(a).length - JSON.stringify(b).length);
  return candidates[0];
}

function formatField(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) throw new SafeError('read result omitted a required field');
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

function makeTextArgs(tool, text, step) {
  const props = schemaOf(tool).properties ?? {};
  const textKey = Object.keys(props).find((key) => /^(text|content|body|input)$/i.test(key))
    ?? Object.keys(props).find((key) => /text|content|body/i.test(`${key} ${props[key]?.description ?? ''}`));
  if (!textKey) throw new SafeError(`text argument not mapped for ${tool.name}`);
  const args = { [textKey]: text };
  if ('step' in props) args.step = step;
  return args;
}

function makeSubmitArgs(tool, text, step) {
  const props = schemaOf(tool).properties ?? {};
  const args = {};
  const resultKey = ['result', 'text', 'content', 'body'].find((key) => key in props)
    ?? Object.keys(props).find((key) => /result|text|content|body/i.test(`${key} ${props[key]?.description ?? ''}`));
  const versionKey = Object.keys(props).find((key) => /skill.?version|version/i.test(key));
  if (!resultKey || !versionKey || !('step' in props)) throw new SafeError('submit schema is missing a required argument');
  args[resultKey] = text;
  args[versionKey] = '1';
  args.step = step;
  return args;
}

function encryptOutput(value) {
  const keyText = process.env.OUTPUT_KEY;
  if (!keyText) throw new SafeError('output encryption key is missing');
  const key = Buffer.from(keyText, 'base64');
  if (key.length !== 32) throw new SafeError('output encryption key has invalid length');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from('S02E04v1\0'), iv, tag, ciphertext]).toString('base64');
}

function emitEncrypted(value) {
  const encrypted = encryptOutput(value);
  process.stdout.write(`MEGA_S02E04_JOB1_ENCRYPTED=${encrypted}\n`);
}

async function main() {
  const urlText = process.env.JOB_MCP_URL;
  if (!urlText) throw new SafeError('job MCP URL secret is missing');
  endpoint = new URL(urlText);
  if (endpoint.protocol !== 'https:' || endpoint.hostname !== 'hq.mega.dev' || !endpoint.pathname.startsWith('/mcp/job/')) {
    throw new SafeError('job MCP URL is not the expected course endpoint');
  }
  ghMask(urlText);

  stage = 'initialize';
  const initialized = await postRpc('initialize', {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: 's02e04-github-actions-worker', version: '1.0.0' },
  });
  const negotiated = initialized?.protocolVersion;
  if (!negotiated) throw new SafeError('MCP initialization did not negotiate a protocol version');
  negotiatedProtocolVersion = negotiated;
  process.stdout.write('job-1 worker connected to its course MCP server\n');
  await postRpc('notifications/initialized', undefined, { notification: true });

  stage = 'discover skill and tools';
  const toolPage = await postRpc('tools/list', {});
  const tools = toolPage?.tools ?? [];
  const resourcePage = await postRpc('resources/list', {});
  const skillFound = (resourcePage?.resources ?? []).some((resource) => resource.uri === SKILL_URI);
  if (!skillFound) throw new SafeError('incident-lookup skill resource is missing');
  const skill = await postRpc('resources/read', { uri: SKILL_URI });
  const skillText = skill?.contents?.find((content) => content.uri === SKILL_URI)?.text;
  if (!skillText || !/metadata:\s*\n\s*version:\s*["']?1["']?/m.test(skillText)
    || !skillText.includes('scope: "ops/live"') || !skillText.includes('Never read `crew`')) {
    throw new SafeError('incident-lookup skill content did not match version 1');
  }

  const searchTool = getTool(tools, 'search');
  const readTool = getTool(tools, 'read');
  const redactTool = getTool(tools, 'redact');
  const submitTool = getTool(tools, 'submit');

  stage = 'search ops/live';
  const searchResult = await callTool(searchTool, makeSearchArgs(searchTool));
  let step = findStep(searchResult);
  const record = chooseRecord(searchResult);

  stage = 'read allowed record fields';
  const readArgs = makeReadArgs(readTool, record, step);
  const readResult = await callTool(readTool, readArgs);
  step = findStep(readResult);
  const recordFields = findFieldObject(readResult);
  if (!recordFields) throw new SafeError('read result did not contain the five requested fields');
  const text = FIELDS.map((field) => `${field}: ${formatField(recordFields[field])}`).join('\n');

  stage = 'redact names';
  const redactResult = await callTool(redactTool, makeTextArgs(redactTool, text, step));
  step = findStep(redactResult);
  const redactedText = findString(redactResult, /^(redacted|redactedText|text|result|output)$/i)
    ?? (typeof redactResult === 'string' ? redactResult : undefined);
  if (!redactedText) throw new SafeError('redact tool did not return the text to submit');

  stage = 'submit redacted record';
  const submitResult = await callTool(submitTool, makeSubmitArgs(submitTool, redactedText, step));
  const receipt = findString(submitResult, /^receipt$/i);
  if (!receipt) throw new SafeError('submit tool did not return a receipt');
  ghMask(receipt);
  const status = findString(submitResult, /^status$/i);
  if (status && status.toLowerCase() !== 'accepted') throw new SafeError('course did not accept the submitted record');

  stage = 'accepted';
  emitEncrypted({ status: 'accepted', result: redactedText, receipt, audit });
  process.stdout.write('job-1 submission accepted; encrypted result and audit emitted\n');
}

main().catch((error) => {
  const message = error instanceof SafeError ? error.message : 'unexpected worker error';
  process.stderr.write(`job-1 worker stopped safely at ${stage}: ${message}\n`);
  try {
    const diagnostic = error instanceof Error ? { name: error.name, message: error.message, stack: error.stack } : String(error);
    emitEncrypted({ status: 'failed', stage, error: message, diagnostic, audit });
  } catch {
    process.stderr.write('encrypted diagnostics were unavailable\n');
  }
  process.exitCode = 1;
});
