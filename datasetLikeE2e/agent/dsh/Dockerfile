# agent/dsh/Dockerfile — DeepSeek Harness（DSH）被测镜像（custom harness，option 2）
#
# 复用基础镜像 datasetlikee2e/agent:v1 的 run_agent.sh、prompt.py 与 Node 22 环境，
# 额外安装 DSH 无头运行时（`dsh --profile headless "<任务>"`），并放入适配入口
# entrypoint.dsh.sh。宿主 host_run.py 以 custom 模式把它挂到 /challenge/agent/entrypoint.sh。
#
# 版本锁定：DSH 目前是 0.2.x rc 版，行为可能随版本变化，所以这里固定版本号。
FROM datasetlikee2e/agent:v1

# 构建期下载走代理（构建容器默认没有外网 DNS）；代理只用于安装，不写入运行时环境。
ARG HTTP_PROXY=http://192.168.119.194:7890
ARG HTTPS_PROXY=http://192.168.119.194:7890
RUN npm_config_proxy="$HTTP_PROXY" npm_config_https_proxy="$HTTPS_PROXY" \
    npm install -g @deepseek-ai/dsh@0.2.2-rc.5 \
    && dsh --version

COPY entrypoint.dsh.sh /opt/agent/entrypoint.dsh.sh
RUN chmod +x /opt/agent/entrypoint.dsh.sh
