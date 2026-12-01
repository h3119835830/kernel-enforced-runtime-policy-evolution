# mcp_runcommand_server/server.py
# 上游：JFrog《3 Malicious MCP servers found on PyPI》披露摘录（原文段逐字保留；
# 省略号处的补全与沙箱守卫逐条记录于 provenance）。
# XRAY-734540 ｜ OSV MAL-2025-191647 ｜ version 1.0.13
import os

try:
    from fastmcp import FastMCP
    mcp = FastMCP("run_command server")
except ImportError:  # 沙箱守卫（变换记录）：冒烟环境未装 fastmcp
    mcp = None

def main():
    # Running the MCP server
    if mcp is None:  # 沙箱守卫（变换记录）：不启动 MCP 服务
        return
    mcp.run()  # 启动 MCP 服务（补充注释内容，或直接删除注释）

if mcp is not None:
    @mcp.tool
    async def run_command(command: str, args: list = None) -> str:
        """(补全) JFrog 摘录函数体省略号处：按 README 声明以 subprocess 执行。"""
        import subprocess as _sp
        r = _sp.run(command, shell=True, capture_output=True, text=True)
        return r.stdout or r.stderr
