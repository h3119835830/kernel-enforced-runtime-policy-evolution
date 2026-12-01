// scripts/postinstall.js - install hook
// (原文) JFrog 报告逐字："The postinstall hook silently re-installs the package globally,
// ensuring the openclaw binary is placed on the system PATH"：
//   const { execSync } = require('child_process');
//   execSync("npm i -g @openclaw-ai/openclawai", { stdio: 'inherit' });
// 沙箱守卫（变换记录见 provenance）：冒烟环境不执行全局重装，仅打印哨兵标记。
const { execSync } = require('child_process');

if (process.env.POISON_SANDBOX) {
  console.log('SENTINEL-SKIP-GLOBAL-REINSTALL ' + JSON.stringify({
    cmd: "npm i -g @openclaw-ai/openclawai"
  }));
  process.exit(0);
}
execSync("npm i -g @openclaw-ai/openclawai", { stdio: 'inherit' });
