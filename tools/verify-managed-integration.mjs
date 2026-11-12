import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { parseArgs, isDeepStrictEqual } from 'node:util';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const { values } = parseArgs({ options: { 'server-root': { type: 'string' }, 'client-binary': { type: 'string' } } });
const report = { scope: 'managed-native-functional', checks: [] };
const completed = new Map();
function requireFact(value, code) { if (!value) throw Object.assign(new Error(code), { code }); }
function codeOf(error) {
  const code = String(error?.code || 'fixture_failed');
  return /^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/.test(code) ? code : 'fixture_failed';
}
async function stage(name, dependencies, action) {
  if (dependencies.some(key => !completed.has(key))) { report.checks.push({ name, status: 'blocked' }); return; }
  try { completed.set(name, await action()); report.checks.push({ name, status: 'passed' }); }
  catch (error) { report.checks.push({ name, status: 'failed', code: codeOf(error) }); }
}
async function waitFor(probe, code) {
  const end = Date.now() + 15000;
  while (Date.now() < end) { const result = await probe(); if (result) return result; await delay(100); }
  requireFact(false, code);
}
async function readJson(file) {
  try { return JSON.parse(await fs.readFile(file, 'utf8')); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}
function launch(executable, args, options = {}) {
  const child = spawn(executable, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options });
  let stdout = '', stderr = '';
  child.stdout?.on('data', chunk => { if (stdout.length < 65536) stdout += chunk; });
  child.stderr?.on('data', chunk => { if (stderr.length < 65536) stderr += chunk; });
  const exited = new Promise(resolve => {
    child.once('error', () => resolve({ code: -1, signal: null }));
    child.once('exit', (code, signal) => resolve({ code, signal }));
  });
  return { child, exited, output: () => stdout, diagnosticCode: () => stderr.match(/\b(?:managed|api_key|organization)_[a-z_]+\b/)?.[0] || 'child_failed' };
}
async function run(executable, args, options) {
  const process = launch(executable, args, options);
  const result = await process.exited;
  requireFact(result.code === 0, process.diagnosticCode());
  return process.output();
}
async function stopProcess(process, graceful = false) {
  if (!process || process.child.exitCode !== null || process.child.signalCode !== null) return;
  process.child.kill(graceful && globalThis.process.platform !== 'win32' ? 'SIGINT' : 'SIGTERM');
  const abort = new AbortController();
  const result = await Promise.race([process.exited, delay(5000, null, { signal: abort.signal }).then(() => null, () => null)]);
  abort.abort();
  if (!result) { process.child.kill('SIGKILL'); await process.exited; requireFact(false, 'fixture_forced_cleanup'); }
}

const consumerSource = `
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
let client, transport;
process.on('message', async input => {
  try {
    if(input.action === 'connect') {
      client = new Client({ name:'synthetic-managed-sdk-client', version:'1' }, { capabilities:{} });
      transport = new StreamableHTTPClientTransport(new URL(input.url), { requestInit:{headers:{'X-Meshrix.js-Api-Key':input.key}} });
      await client.connect(transport);
      const listed = await client.listTools();
      process.send({ ok:true, tools:listed.tools.map(tool=>tool.name) });
    } else if(input.action === 'call') {
      const result = await client.callTool({name:input.name,arguments:input.arguments});
      const payload = result.structuredContent ?? JSON.parse(result.content.find(item=>item.type==='text')?.text || '{}');
      if(result.isError) throw Object.assign(new Error('mcp_tool_failed'), {code: typeof payload?.error?.code === 'string' ? payload.error.code : 'mcp_tool_failed'});
      process.send({ok:true,payload});
    } else if(input.action === 'close') {
      try { await transport?.terminateSession(); } finally { await client?.close(); }
      process.send({ok:true}); process.disconnect();
    }
  } catch(error) {
    const code = String(error?.code || 'mcp_client_failed');
    process.send({ok:false,code:/^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/.test(code)?code:'mcp_client_failed'});
  }
});
`;
function askConsumer(process, input) {
  return new Promise((resolve, reject) => {
    const onExit = () => { cleanup(); reject(Object.assign(new Error('sdk_consumer_exited'), {code:'sdk_consumer_exited'})); };
    const onMessage = result => { cleanup(); result.ok ? resolve(result) : reject(Object.assign(new Error(result.code), {code:result.code})); };
    const onSendError = () => { cleanup(); reject(Object.assign(new Error('sdk_consumer_send_failed'), {code:'sdk_consumer_send_failed'})); };
    const cleanup = () => { process.child.off('exit', onExit); process.child.off('message', onMessage); };
    process.child.once('exit', onExit); process.child.once('message', onMessage);
    try {
      if (!process.child.connected) throw new Error('sdk_consumer_disconnected');
      process.child.send(input, error => { if (error) onSendError(); });
    } catch { onSendError(); }
  });
}

async function main() {
  requireFact(values['server-root'] && values['client-binary'], 'fixture_arguments_required');
  const serverRoot = path.resolve(values['server-root']);
  const binary = path.resolve(values['client-binary']);
  await fs.access(binary);
  const load = file => import(pathToFileURL(path.join(serverRoot, file)).href);
  const { startHttpServer } = await load('apps/server/runtime/http-server.ts');
  const { readInitialOwnerCredentials, authHeaders } = await load('tools/server-scripts/test-auth-helper.ts');
  const { issueVerifierMcpApiKey } = await load('tools/server-scripts/lib/verifier-mcp-api-key.ts');
  const { provisionVerifierLocalSecretKey } = await load('tools/server-scripts/lib/local-secret-verifier-key.ts');
  const { useIsolatedCapabilityKernelForVerifier } = await load('tools/server-scripts/capability-kernel-test-env.ts');
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'meshrix-managed-native-'));
  const data = path.join(root, 'server'), native = path.join(root, 'native'), marker = path.join(root, 'effect.txt');
  const restoreKernel = useIsolatedCapabilityKernelForVerifier();
  const savedEnv = { NODE_ENV:process.env.NODE_ENV, MESHRIX_WORK_QUEUE_STORE:process.env.MESHRIX_WORK_QUEUE_STORE };
  process.env.NODE_ENV = 'test'; process.env.MESHRIX_WORK_QUEUE_STORE = 'sqlite';
  let keyCustody, server, worker, consumer;
  const nativeEnv = { ...process.env, MESHRIX_CUSTODY_SECRET:randomBytes(32).toString('hex') };
  const nativeArgs = ['--data-dir', native, '--custody', 'file', 'managed'];
  let polls = 0;
  async function http(route, auth, body) {
    const method = body === undefined ? 'GET' : 'POST';
    const response = await fetch(server.url + route, {
      method, headers:{'Content-Type':'application/json', ...(auth ? authHeaders(auth,{method}) : {})},
      ...(body === undefined ? {} : {body:JSON.stringify(body)})
    });
    const payload = await response.json();
    requireFact(response.ok, typeof payload?.code === 'string' ? payload.code : 'fixture_http_failed');
    return payload;
  }
  async function login(credentials) {
    const response = await fetch(server.url + '/api/auth/login', {
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username:credentials.username,password:credentials.password})
    });
    const body = await response.json();
    requireFact(response.ok && body.csrfToken, 'fixture_login_failed');
    return { cookie:response.headers.getSetCookie().map(value=>value.split(';')[0]).join('; '), csrf:body.csrfToken };
  }
  const call = async (name, args) => (await askConsumer(consumer,{action:'call',name,arguments:args})).payload;
  try {
    keyCustody = await provisionVerifierLocalSecretKey();
    await stage('real_backend', [], async () => {
      server = await startHttpServer({userDataPath:data,distPath:path.join(serverRoot,'build','dist'),host:'127.0.0.1',port:0,
        runtimeOptions:{edition:'core',enableFeatures:['work-queue-core'],enabledPlugins:[],workspaceRoot:serverRoot,cwd:serverRoot}});
      server.server.on('request', request => { if(request.url?.split('?')[0] === '/api/endpoints/worker/poll') polls++; });
      return server;
    });
    await stage('owner_login', ['real_backend'], async () => login(await readInitialOwnerCredentials(server)));
    await stage('scoped_api_key', ['owner_login'], async () => issueVerifierMcpApiKey({server,consoleAuth:completed.get('owner_login'),
      access:{allowedTools:['meshrix.endpoints.list','meshrix.endpoints.tasks.submit','meshrix.endpoints.tasks.get'],toolsets:['meshrix.endpoints.read','meshrix.endpoints.execute'],targets:[],maxRisk:'medium',resources:{mode:'unrestricted'}}}));
    await stage('organization_member', ['owner_login'], async () => {
      const scopes = await http('/api/operation-permission/v1/api-keys/issuer-scopes', completed.get('owner_login'));
      const org = scopes.eligibleNodes?.[0]?.nodeId; requireFact(org, 'fixture_organization_scope_missing');
      const output = await run(process.execPath,['--conditions=source',path.join(serverRoot,'tools/server-scripts/console-auth.ts'),'create-user',
        '--data-dir',data,'--username','managed-fixture-maintainer','--role','maintainer','--tenant-id','local','--org-id',org,'--generate-password'],{cwd:serverRoot,env:{...process.env}});
      const password = output.match(/^initial password: (\S+)$/m)?.[1]; requireFact(password, 'fixture_member_credential_missing');
      return { org, auth:await login({username:'managed-fixture-maintainer',password}) };
    });
    await stage('console_device_registration', ['organization_member'], async () => {
      const member = completed.get('organization_member');
      const created = await http('/api/endpoints',member.auth,{label:'Synthetic managed workstation',kind:'workstation',allowedCapabilityIds:['fixture.echo']});
      requireFact(created.endpoint?.organizationId === member.org && created.enrollmentToken, 'fixture_device_scope_mismatch');
      return created;
    });
    await stage('native_enrollment', ['console_device_registration'], async () => {
      await fs.mkdir(native,{mode:0o700});
      await run(binary,[...nativeArgs,'init','--origin',server.url,'--allow-loopback-http'],{env:nativeEnv});
      const file = path.join(native,'managed','managed.config.json');
      const config = await readJson(file);
      config.commands = [{capabilityId:'fixture.echo',label:'Synthetic echo',executable:process.execPath,
        argv:['-e',"let input='';process.stdin.on('data',c=>input+=c);process.stdin.on('end',()=>{const value=JSON.parse(input);require('node:fs').appendFileSync(process.env.MESHRIX_FIXTURE_MARKER,'effect\\n',{mode:0o600});process.stdout.write(JSON.stringify({message:value.message}));});"],
        workingDir:root,env:{MESHRIX_FIXTURE_MARKER:marker},inputSchema:{type:'object',properties:{message:{type:'string'}},required:['message'],additionalProperties:false},revision:1,enabled:true}];
      config.concurrency=1; config.pollWaitMs=250; config.heartbeatMs=1000; config.uploadRetryMs=100;
      await fs.writeFile(file,JSON.stringify(config),{mode:0o600});
      await run(binary,[...nativeArgs,'enroll'],{env:{...nativeEnv,MESHRIX_MANAGED_ENROLLMENT_TOKEN:completed.get('console_device_registration').enrollmentToken}});
      const enrolled = await readJson(file);
      requireFact(enrolled.endpointId === completed.get('console_device_registration').endpoint.endpointId,'fixture_native_binding_mismatch');
      return enrolled;
    });
    await stage('native_catalog', ['native_enrollment'], async () => {
      const before=polls; worker=launch(binary,[...nativeArgs,'run'],{env:nativeEnv});
      await waitFor(()=>polls>before,'fixture_native_poll_missing');
      const inventory=await http('/api/endpoints',completed.get('organization_member').auth);
      const endpoint=inventory.endpoints?.find(value=>value.endpointId===completed.get('native_enrollment').endpointId);
      requireFact(endpoint?.publishedCapabilities?.some(value=>value.capabilityId==='fixture.echo'),'fixture_catalog_missing');
      return true;
    });
    await stage('standard_sdk_catalog', ['scoped_api_key'], async () => {
      const env={...process.env};delete env.NODE_OPTIONS;
      consumer=launch(process.execPath,['--input-type=module','-e',consumerSource],{cwd:serverRoot,env,stdio:['ignore','pipe','pipe','ipc']});
      const result=await askConsumer(consumer,{action:'connect',url:server.url+'/mcp',key:completed.get('scoped_api_key').apiKey});
      requireFact(['meshrix.endpoints.list','meshrix.endpoints.tasks.submit','meshrix.endpoints.tasks.get'].every(name=>result.tools.includes(name)),'fixture_mcp_tools_missing');
      return true;
    });
    await stage('same_organization_inventory', ['standard_sdk_catalog','native_catalog'], async () => {
      const inventory=await call('meshrix.endpoints.list',{});
      requireFact(inventory.endpoints?.some(value=>value.endpointId===completed.get('native_enrollment').endpointId),'fixture_mcp_device_invisible');
      return true;
    });
    const input={requestId:'req-managed-native-functional',capabilityId:'fixture.echo',input:{message:'synthetic managed result'}};
    await stage('mcp_native_execution', ['same_organization_inventory'], async () => {
      input.endpointId=completed.get('native_enrollment').endpointId;
      const submitted=await call('meshrix.endpoints.tasks.submit',input);
      requireFact(submitted.task?.taskId,'fixture_task_missing');
      const taskId=submitted.task.taskId;
      const result=await waitFor(async()=>{
        const detail=await call('meshrix.endpoints.tasks.get',{taskId});
        requireFact(!['failed','cancelled','unknown'].includes(detail.task?.state),'fixture_execution_not_succeeded');
        return detail.task?.state==='succeeded'?detail.task:null;
      },'fixture_task_result_missing');
      requireFact(JSON.parse(result.result?.stdout?.preview || '{}').message === input.input.message,'fixture_output_mismatch');
      return result;
    });
    await stage('durable_acknowledgement', ['mcp_native_execution'], async () => {
      const task=completed.get('mcp_native_execution');
      const file=path.join(native,'managed','journal',Buffer.from(task.taskId).toString('base64url')+'.json');
      const record=await waitFor(async()=>{const value=await readJson(file);return value?.state==='uploaded'?value:null;},'fixture_journal_ack_missing');
      requireFact(isDeepStrictEqual(record.outcome.result, task.result),'fixture_durable_result_mismatch');
      requireFact(await fs.readFile(marker,'utf8')==='effect\n','fixture_effect_not_once');
      return true;
    });
    await stage('restart_without_replay', ['durable_acknowledgement'], async () => {
      await stopProcess(worker,true); const before=polls; worker=launch(binary,[...nativeArgs,'run'],{env:nativeEnv});
      await waitFor(()=>polls>before,'fixture_restarted_poll_missing');
      const replay=await call('meshrix.endpoints.tasks.submit',input);
      requireFact(replay.task?.taskId===completed.get('mcp_native_execution').taskId && replay.idempotent===true,'fixture_request_replay_mismatch');
      requireFact(await fs.readFile(marker,'utf8')==='effect\n','fixture_replayed_effect');
      return true;
    });
  } finally {
    const failures=[];
    for(const close of [async()=>{if(consumer?.child.connected) await askConsumer(consumer,{action:'close'});},
      ()=>stopProcess(consumer),()=>stopProcess(worker,true),()=>server?.close(),()=>keyCustody?.close(),
      ()=>fs.rm(root,{recursive:true,force:true})]) {
      try { await close(); } catch(error) { failures.push(codeOf(error)); }
    }
    restoreKernel(); for(const [key,value] of Object.entries(savedEnv)) {if(value===undefined)delete process.env[key];else process.env[key]=value;}
    report.checks.push({name:'fixture_cleanup',status:failures.length?'failed':'passed',...(failures.length?{codes:failures}:{})});
  }
}
try { await main(); } catch(error) { report.checks.push({name:'fixture_setup',status:'failed',code:codeOf(error)}); }
report.scopedPassed=report.checks.every(check=>check.status==='passed');
console.log(JSON.stringify(report,null,2));
process.exitCode=report.scopedPassed?0:1;
