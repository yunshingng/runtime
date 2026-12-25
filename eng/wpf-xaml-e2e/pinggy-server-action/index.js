'use strict';
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const crypto = require('crypto');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function main() {
  const workspace = process.env.GITHUB_WORKSPACE;
  const scriptPath = path.resolve(workspace, process.env.INPUT_SCRIPT_PATH || '');
  const configPath = path.resolve(workspace, process.env.INPUT_CONFIG_PATH || '');
  const timeoutSeconds = Math.max(60, Number(process.env.INPUT_TIMEOUT_SECONDS || '720'));

  if (!fs.existsSync(scriptPath)) throw new Error('Server script not found: ' + scriptPath);
  if (!process.env.ACTIONS_RUNTIME_URL || !process.env.ACTIONS_RUNTIME_TOKEN) {
    throw new Error('GitHub Actions artifact runtime credentials are unavailable to this action.');
  }

  const token = crypto.randomBytes(16).toString('hex');
  const artifactModule = await import('@actions/artifact');
  const DefaultArtifactClient = artifactModule.DefaultArtifactClient;
  if (!DefaultArtifactClient) throw new Error('Artifact SDK did not export DefaultArtifactClient.');

  const child = spawn('pwsh.exe', [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', scriptPath, '-Token', token, '-TimeoutSeconds', '600'
  ], {
    cwd: workspace,
    env: process.env,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  });

  child.stdout.on('data', chunk => process.stdout.write(chunk));
  child.stderr.on('data', chunk => process.stderr.write(chunk));

  let childError = null;
  let childExit = null;
  child.on('error', error => { childError = error; });
  child.on('exit', (code, signal) => { childExit = { code, signal }; });

  let uploaded = false;
  const deadline = Date.now() + timeoutSeconds * 1000;
  try {
    while (!childExit && !childError && Date.now() < deadline) {
      if (!uploaded && fs.existsSync(configPath)) {
        const artifact = new DefaultArtifactClient();
        const result = await artifact.uploadArtifact(
          'wpf-xaml-pinggy-client-config',
          [configPath],
          { retentionDays: 1, compressionLevel: 6 }
        );
        uploaded = true;
        console.log('Endpoint artifact uploaded: id=' + result.id + ', size=' + result.size);
      }
      await sleep(250);
    }

    if (!childExit && !childError) {
      child.kill();
      throw new Error('Server process exceeded ' + timeoutSeconds + ' seconds.');
    }
    if (childError) throw childError;
    if (!uploaded) throw new Error('Server exited without producing the client config artifact.');
    if (childExit.code !== 0) throw new Error('Server PowerShell process failed: exit=' + childExit.code + ', signal=' + childExit.signal);
  } finally {
    if (!childExit) {
      try { child.kill(); } catch (_) {}
    }
  }
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
});
